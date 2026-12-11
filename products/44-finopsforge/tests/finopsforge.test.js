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

const { createApp, STRICT_CSP } = require('../src/server');
const { parseUsdToMicros, formatMicrosUsd } = require('../src/security');
const { apportionMicrosExact } = require('../src/allocation-engine');
const {
  FinOpsForgeClient,
  verifySavingsCertificate,
  verifyBudgetCertificate,
  verifyShowbackCertificate,
  verifyPostureAttestation,
  verifyWebhookSignature,
  requireWithinBudget,
  finOpsForgeWebhookMiddleware
} = require('../sdk/index');

const PRODUCT_DIR = path.join(__dirname, '..');
const CLI_PATH = path.join(PRODUCT_DIR, 'bin', 'finopsforge.js');

function tempDataFile(name) {
  return path.join(os.tmpdir(), `finopsforge-test-${name}-${Date.now()}-${Math.random().toString(16).slice(2)}.json`);
}

async function startTestServer(opts = {}) {
  const dataFile = tempDataFile(opts.name || 'run');
  const app = createApp({ dataFile, allowLocalTestWebhooks: Boolean(opts.allowLocalTestWebhooks) });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const keys = app.seedInfo.keys;
  const adminClient = new FinOpsForgeClient({ baseUrl, apiKey: keys.admin, actorEmail: 'admin@nimbusai.io' });
  const cfoClient = new FinOpsForgeClient({ baseUrl, apiKey: keys.cfo_approver, actorEmail: 'cfo@nimbusai.io' });
  const finopsClient = new FinOpsForgeClient({ baseUrl, apiKey: keys.finops_lead, actorEmail: 'finops@nimbusai.io' });
  const engClient = new FinOpsForgeClient({ baseUrl, apiKey: keys.eng_owner, actorEmail: 'eng@nimbusai.io' });
  const auditorClient = new FinOpsForgeClient({ baseUrl, apiKey: keys.auditor, actorEmail: 'auditor@nimbusai.io' });
  const observerClient = new FinOpsForgeClient({ baseUrl, apiKey: keys.observer, actorEmail: 'observer@nimbusai.io' });

  const cleanup = async () => {
    await app.close();
    try { if (fs.existsSync(dataFile)) fs.unlinkSync(dataFile); } catch { /* ignore */ }
  };

  return {
    app,
    dataFile,
    baseUrl,
    keys,
    adminClient,
    cfoClient,
    finopsClient,
    engClient,
    auditorClient,
    observerClient,
    cleanup
  };
}

test('01. Health, seeded workspace summary, and 6-role RBAC enforcement', async () => {
  const env = await startTestServer({ name: 't01' });
  try {
    const health = await env.adminClient.health();
    assert.equal(health.status, 'ok');
    assert.equal(health.product, 'FinOpsForge');

    const summary = await env.adminClient.getSummary();
    assert.equal(summary.workspace.name, 'NimbusAI Cloud');
    assert.ok(summary.kpis.totalSpendMicros > 0);
    assert.equal(summary.kpis.reconciliationDriftMicros, 0);
    assert.equal(summary.kpis.auditChainValid, true);

    // Missing API key -> 401
    const unauth = new FinOpsForgeClient({ baseUrl: env.baseUrl });
    await assert.rejects(() => unauth.getSummary(), (err) => err.status === 401 && err.code === 'UNAUTHORIZED');

    // Observer can read summary, cannot create budgets or rotate JWKS -> 403
    const obsSummary = await env.observerClient.getSummary();
    assert.equal(obsSummary.workspace.name, 'NimbusAI Cloud');
    await assert.rejects(
      () => env.observerClient.createBudget({ name: 'Unauthorized', limitUsd: 100 }),
      (err) => err.status === 403 && err.code === 'FORBIDDEN_ROLE'
    );
    await assert.rejects(
      () => env.auditorClient.rotateJwks(),
      (err) => err.status === 403 && err.code === 'FORBIDDEN_ROLE'
    );
  } finally {
    await env.cleanup();
  }
});

test('02. Exact integer micro-dollar math & Hamilton zero-drift apportionment', () => {
  assert.equal(parseUsdToMicros('12.345678'), 12_345_678);
  assert.equal(parseUsdToMicros('$0.000180'), 180);
  assert.equal(parseUsdToMicros('-42.50'), -42_500_000);
  assert.equal(formatMicrosUsd(12_345_678, 2), '$12.35');
  assert.equal(formatMicrosUsd(180, 6), '$0.000180');

  // Split 100 micros across 3 equal weights: must sum to exactly 100 (34 + 33 + 33)
  const split3 = apportionMicrosExact(100, { a: 1, b: 1, c: 1 });
  assert.equal(split3.a + split3.b + split3.c, 100);
  assert.equal(split3.a, 34);
  assert.equal(split3.b, 33);
  assert.equal(split3.c, 33);

  // Prime pool split across irregular weights
  const primeTotal = 999_999_937;
  const splitIrregular = apportionMicrosExact(primeTotal, { ai: 173, data: 291, eng: 537, ops: 89 });
  const sum = Object.values(splitIrregular).reduce((a, b) => a + b, 0);
  assert.equal(sum, primeTotal);
});

test('03. FOCUS 1.0 CSV ingestion with quoted commas, BOM, and SHA-256 idempotency deduplication', async () => {
  const env = await startTestServer({ name: 't03' });
  try {
    const csv = '\uFEFFChargePeriodStart,ProviderName,ServiceName,ServiceCategory,ResourceId,ResourceName,RegionName,BilledCost,EffectiveCost,PricingQuantity,PricingUnit,Tags\n' +
      '2026-12-15,AWS,AmazonS3,Storage,arn:aws:s3:::lake-prod,"Data Lake, Primary Bucket",us-east-1,45.125,40.000500,1200,GB,"env=prod;owner=data;cost_center=data-infra;tenant=tnt_acme_ent"\n' +
      '2026-12-15,Google Cloud,CloudRun,Compute,gcp:run:api-eu,"API Service, EU",europe-west1,19.75,19.75,48,Hrs,"env=prod;owner=core;cost_center=engineering;tenant=tnt_nordic_fin"\n';

    const first = await env.finopsClient.ingestFocus({ csv });
    assert.equal(first.inserted, 2);
    assert.equal(first.duplicatesSkipped, 0);
    assert.equal(first.totalInsertedMicros, 59_750_500);

    // Re-importing exact same CSV must skip 100% duplicates
    const second = await env.finopsClient.ingestFocus({ csv });
    assert.equal(second.inserted, 0);
    assert.equal(second.duplicatesSkipped, 2);
    assert.equal(second.totalInsertedMicros, 0);
  } finally {
    await env.cleanup();
  }
});

test('04. AWS CUR CSV adapter normalizes Savings Plan effective cost and user resourceTags', async () => {
  const env = await startTestServer({ name: 't04' });
  try {
    const curCsv = [
      'identity/LineItemId,lineItem/UsageStartDate,lineItem/ProductCode,lineItem/ResourceId,product/region,product/instanceType,lineItem/UnblendedCost,savingsPlan/SavingsPlanEffectiveCost,lineItem/UsageAmount,pricing/unit,resourceTags/user:env,resourceTags/user:owner,resourceTags/user:cost_center,resourceTags/user:tenant',
      'cur-001,2026-12-15T00:00:00Z,AmazonEC2,i-0curprod123,us-east-1,c7g.2xlarge,120.00,88.50,24,Hrs,prod,sre,engineering,tnt_brightcart'
    ].join('\n');

    const res = await env.finopsClient.ingestCur({ csv: curCsv });
    assert.equal(res.inserted, 1);
    assert.equal(res.totalInsertedMicros, 88_500_000);

    const costs = await env.finopsClient.listCosts({ tenantId: 'tnt_brightcart' });
    const imported = costs.items.find((i) => i.resourceId === 'i-0curprod123');
    assert.ok(imported);
    assert.equal(imported.billedCostMicros, 120_000_000);
    assert.equal(imported.effectiveCostMicros, 88_500_000);
    assert.equal(imported.effectiveCostCenter, 'engineering');
    assert.equal(imported.sourceFormat, 'aws-cur');
  } finally {
    await env.cleanup();
  }
});

test('05. AI LLM/GPU token metering exact micro-dollars, custom rate cards, and idempotency', async () => {
  const env = await startTestServer({ name: 't05' });
  try {
    // 1M input gpt-4o-mini ($0.15) + 1M output ($0.60) = $0.75 = 750,000 micros
    const est = await env.engClient.estimateAiUsage({
      model: 'gpt-4o-mini',
      inputTokens: 1_000_000,
      outputTokens: 1_000_000
    });
    assert.equal(est.totalMicros, 750_000);

    // Register custom enterprise model rate card
    await env.finopsClient.upsertAiRate({
      model: 'custom-vision-v2',
      provider: 'Internal Cluster',
      inputPer1MUsd: 0.50,
      outputPer1MUsd: 2.00
    });

    const m1 = await env.engClient.meterAiUsage({
      idempotencyKey: 'req-custom-vision-001',
      model: 'custom-vision-v2',
      inputTokens: 2_000_000, // $1.00 = 1,000,000 micros
      outputTokens: 500_000,  // $1.00 = 1,000,000 micros
      tenantId: 'tnt_acme_ent',
      costCenter: 'ai-platform',
      feature: 'ocr-pipeline'
    });
    assert.equal(m1.duplicated, false);
    assert.equal(m1.item.effectiveCostMicros, 2_000_000);

    // Duplicate idempotencyKey returns existing without double-billing
    const m2 = await env.engClient.meterAiUsage({
      idempotencyKey: 'req-custom-vision-001',
      model: 'custom-vision-v2',
      inputTokens: 2_000_000,
      outputTokens: 500_000,
      tenantId: 'tnt_acme_ent'
    });
    assert.equal(m2.duplicated, true);
    assert.equal(m2.item.id, m1.item.id);
  } finally {
    await env.cleanup();
  }
});

test('06. Zero-eval allocation rules and Tag Hygiene Scorecard remediate untagged spend', async () => {
  const env = await startTestServer({ name: 't06' });
  try {
    const before = await env.finopsClient.getAllocationReport();
    assert.ok(before.unallocatedMicros > 0);
    assert.ok(before.untaggedOffenders.length > 0);

    // Create rule mapping orphan sandbox instances to engineering
    await env.finopsClient.upsertAllocationRule({
      name: 'Assign Orphan GPU Sandboxes to Engineering',
      priority: 5,
      match: { resourcePrefix: 'i-0orphan-' },
      assignCostCenter: 'engineering'
    });

    const after = await env.finopsClient.getAllocationReport();
    assert.equal(after.unallocatedMicros, 0);
    assert.equal(after.allocationCoveragePct, 100);
    assert.equal(after.reconciliationDriftMicros, 0);
  } finally {
    await env.cleanup();
  }
});

test('07. Shared-cost reallocation strategies preserve exact 0 micros reconciliation drift', async () => {
  const env = await startTestServer({ name: 't07' });
  try {
    for (const policy of [
      { strategy: 'proportional_direct_spend' },
      { strategy: 'even_split' },
      { strategy: 'fixed_weights', fixedWeights: { 'ai-platform': 50, 'data-infra': 30, engineering: 20 } }
    ]) {
      const updated = await env.cfoClient.updateSharedCostPolicy(policy);
      assert.equal(updated.report.reconciliationDriftMicros, 0);
      const sharedRow = updated.report.costCenters.find((c) => c.costCenter === 'shared-platform');
      assert.equal(sharedRow.fullyLoadedMicros, 0);
      const sumLoaded = updated.report.costCenters.reduce((acc, c) => acc + c.fullyLoadedMicros, 0);
      assert.equal(sumLoaded, updated.report.totalMicros);
    }
  } finally {
    await env.cleanup();
  }
});

test('08. Per-tenant Unit Economics identifies HEALTHY, WATCH, and UNDERWATER AI tenants', async () => {
  const env = await startTestServer({ name: 't08' });
  try {
    const report = await env.cfoClient.getTenantMargins();
    assert.equal(report.tenantCount, 5);
    assert.ok(report.underwaterCount >= 1);

    const hyper = report.tenants.find((t) => t.tenantId === 'tnt_hyperprompt_ai');
    assert.ok(hyper);
    assert.equal(hyper.marginStatus, 'UNDERWATER');
    assert.ok(hyper.aiCogsMicros > 0);
    assert.ok(hyper.totalCogsMicros > hyper.mrrMicros); // Negative gross margin!

    const acme = report.tenants.find((t) => t.tenantId === 'tnt_acme_ent');
    assert.ok(acme);
    assert.equal(acme.marginStatus, 'HEALTHY');
    assert.ok(acme.grossMarginPct >= 70);
    assert.ok(acme.costPerUserMicros > 0);
  } finally {
    await env.cleanup();
  }
});

test('09. Tenant MRR upsert dynamically recalculates unit economics and gross margin status', async () => {
  const env = await startTestServer({ name: 't09' });
  try {
    // Re-price underwater legacy tenant from $2,400/mo -> $15,000/mo Enterprise AI tier
    await env.cfoClient.upsertTenant({
      id: 'tnt_hyperprompt_ai',
      name: 'HyperPrompt Agency',
      planTier: 'Enterprise AI Repriced',
      mrrUsd: 15000,
      activeUsers: 50,
      apiCalls: 1_450_000,
      aiRequests: 118_000
    });

    const report = await env.cfoClient.getTenantMargins();
    const hyper = report.tenants.find((t) => t.tenantId === 'tnt_hyperprompt_ai');
    assert.equal(hyper.marginStatus, 'HEALTHY');
    assert.ok(hyper.grossMarginPct >= 70);
  } finally {
    await env.cleanup();
  }
});

test('10. Statistical Z-Score & IQR anomaly detector catches Day-14 AI spike and supports triage', async () => {
  const env = await startTestServer({ name: 't10' });
  try {
    const list = await env.finopsClient.listAnomalies('OPEN');
    assert.ok(list.count >= 1);
    const hyperSpike = list.anomalies.find((a) => a.scopeKey === 'tnt_hyperprompt_ai' || a.scopeKey === 'gpt-4o');
    assert.ok(hyperSpike);
    assert.ok(hyperSpike.zScore >= 2.5);
    assert.ok(hyperSpike.pctIncrease >= 100);
    assert.equal(hyperSpike.severity, 'CRITICAL');

    const acked = await env.engClient.triageAnomaly(hyperSpike.id, {
      status: 'ACKNOWLEDGED',
      rootCause: 'Infinite retry loop in autonomous agent workflow'
    });
    assert.equal(acked.status, 'ACKNOWLEDGED');
    assert.equal(acked.acknowledgedBy, 'eng@nimbusai.io');

    const resolved = await env.engClient.triageAnomaly(hyperSpike.id, { status: 'RESOLVED' });
    assert.equal(resolved.status, 'RESOLVED');
  } finally {
    await env.cleanup();
  }
});

test('11. Live anomaly scan detects newly ingested multi-day service spend spike', async () => {
  const env = await startTestServer({ name: 't11' });
  try {
    const items = [];
    for (let d = 1; d <= 6; d += 1) {
      items.push({
        lineItemId: `snow-day-${d}`,
        ChargePeriodStart: `2026-12-0${d}`,
        ProviderName: 'Snowflake',
        ServiceName: 'WarehouseXL',
        ResourceId: 'sf:wh:analytics',
        BilledCost: d === 6 ? '620.00' : String(50 + (d % 2) * 2),
        EffectiveCost: d === 6 ? '620.00' : String(50 + (d % 2) * 2),
        Tags: { env: 'prod', owner: 'bi', cost_center: 'data-infra' }
      });
    }
    await env.finopsClient.ingestFocus({ items });
    const scan = await env.finopsClient.scanAnomalies();
    const snowAnom = scan.newlyDetected.find((a) => a.scopeKey === 'Snowflake:WarehouseXL');
    assert.ok(snowAnom);
    assert.equal(snowAnom.severity, 'CRITICAL');
    assert.ok(snowAnom.deltaMicros > 500_000_000);
  } finally {
    await env.cleanup();
  }
});

test('12. Budget burn-rate evaluation, forecast projection, and kill-switch states', async () => {
  const env = await startTestServer({ name: 't12' });
  try {
    const { budgets } = await env.finopsClient.listBudgets();
    const hyperBdg = budgets.find((b) => b.scopeKey === 'tnt_hyperprompt_ai');
    assert.ok(hyperBdg);
    assert.equal(hyperBdg.status, 'BREACHED');
    assert.equal(hyperBdg.killSwitchState, 'TRIGGERED_HARD_STOP');
    assert.ok(hyperBdg.utilizationPct >= 100);
    assert.ok(hyperBdg.forecastMicros > hyperBdg.actualMicros);

    const dataBdg = budgets.find((b) => b.scopeKey === 'data-infra');
    assert.ok(dataBdg);
    assert.notEqual(dataBdg.killSwitchState, 'TRIGGERED_HARD_STOP');
  } finally {
    await env.cleanup();
  }
});

test('13. CI/CD & runtime Budget Gate returns BLOCK on triggered kill-switch and projected overruns', async () => {
  const env = await startTestServer({ name: 't13' });
  try {
    const blocked = await env.engClient.evaluateBudgetGate({ tenantId: 'tnt_hyperprompt_ai' });
    assert.equal(blocked.decision, 'BLOCK');
    assert.equal(blocked.allowed, false);
    assert.ok(blocked.blockingReasons.some((r) => r.code === 'BUDGET_KILL_SWITCH_TRIGGERED'));

    const allowed = await env.engClient.evaluateBudgetGate({ costCenter: 'data-infra' });
    assert.equal(allowed.allowed, true);

    // Projected extra $4,000 deployment pushes data-infra ($4,500 cap) past 100% -> BLOCK
    const projectedBlock = await env.engClient.evaluateBudgetGate({
      costCenter: 'data-infra',
      estimatedAdditionalUsd: 4000
    });
    assert.equal(projectedBlock.decision, 'BLOCK');
    assert.equal(projectedBlock.allowed, false);
  } finally {
    await env.cleanup();
  }
});

test('14. Dual-Control Budget Override enforces SoD (409 SELF_APPROVAL_FORBIDDEN) and mints FFBG1 cert', async () => {
  const env = await startTestServer({ name: 't14' });
  try {
    const { budgets } = await env.cfoClient.listBudgets();
    const hyperBdg = budgets.find((b) => b.scopeKey === 'tnt_hyperprompt_ai');

    // Self-approval attempt must be rejected with 409 SELF_APPROVAL_FORBIDDEN
    await assert.rejects(
      () => env.cfoClient.overrideBudget(hyperBdg.budgetId, {
        requesterEmail: 'cfo@nimbusai.io',
        approverEmail: 'cfo@nimbusai.io',
        newLimitUsd: 5000
      }),
      (err) => err.status === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
    );

    // Independent CFO approval succeeds and issues Ed25519 FFBG1 certificate
    const approved = await env.cfoClient.overrideBudget(hyperBdg.budgetId, {
      requesterEmail: 'eng-owner@nimbusai.io',
      approverEmail: 'cfo@nimbusai.io',
      newLimitUsd: 5000,
      reason: 'Temporary enterprise migration headroom',
      ttlHours: 48
    });
    assert.equal(approved.certificate.certType, 'FFBG1');
    assert.equal(approved.evaluation.overrideActive, true);

    const jwks = await env.cfoClient.getJwks();
    const offline = verifyBudgetCertificate(approved.certificate.token, jwks);
    assert.equal(offline.valid, true);
    assert.equal(offline.payload.approvedLimitMicros, 5_000_000_000);

    // Budget gate now ALLOWS traffic while override is active
    const gateAfter = await env.engClient.evaluateBudgetGate({ tenantId: 'tnt_hyperprompt_ai' });
    assert.equal(gateAfter.allowed, true);
  } finally {
    await env.cleanup();
  }
});

test('15. Automated FinOps waste discovery proposes actionable LLM & orphan cleanup savings', async () => {
  const env = await startTestServer({ name: 't15' });
  try {
    const discovered = await env.finopsClient.discoverSavings();
    assert.ok(discovered.discoveredCount >= 1);
    assert.ok(discovered.discovered.some((s) => s.category === 'idle_cleanup'));
  } finally {
    await env.cleanup();
  }
});

test('16. Rightsizing Savings Lifecycle + Dual-Control SoD mints offline-verifiable FFSV1 certificate', async () => {
  const env = await startTestServer({ name: 't16' });
  try {
    const rec = await env.finopsClient.createSavings({
      title: 'Rightsize NAT Gateway Cross-AZ Traffic via VPC Endpoints',
      category: 'rightsizing',
      provider: 'AWS',
      costCenter: 'shared-platform',
      estimatedMonthlySavingsUsd: 620
    });

    // Cannot verify before implementation -> 409
    await assert.rejects(
      () => env.cfoClient.verifySavings(rec.id, { realizedMonthlySavingsUsd: 600 }),
      (err) => err.status === 409 && err.code === 'SAVINGS_NOT_IMPLEMENTED'
    );

    await env.engClient.implementSavings(rec.id, {
      implementerEmail: 'eng@nimbusai.io',
      notes: 'Deployed S3 & DynamoDB Gateway Endpoints in us-east-1'
    });

    // Same person trying to self-verify -> 409 SELF_APPROVAL_FORBIDDEN
    await assert.rejects(
      () => env.adminClient.verifySavings(rec.id, { verifierEmail: 'eng@nimbusai.io' }),
      (err) => err.status === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
    );

    // Independent CFO verification succeeds & issues FFSV1 certificate
    const verified = await env.cfoClient.verifySavings(rec.id, {
      verifierEmail: 'cfo@nimbusai.io',
      realizedMonthlySavingsUsd: 640
    });
    assert.equal(verified.savings.status, 'VERIFIED');
    assert.equal(verified.savings.realizedAnnualSavingsMicros, 7_680_000_000);
    assert.equal(verified.certificate.certType, 'FFSV1');

    const jwks = await env.cfoClient.getJwks();
    const check = verifySavingsCertificate(verified.certificate.token, jwks);
    assert.equal(check.valid, true);
    assert.equal(check.payload.realizedAnnualSavingsMicros, 7_680_000_000);
  } finally {
    await env.cleanup();
  }
});

test('17. Zero-downtime dual-key Ed25519 JWKS rotation validates both previous and new certificates', async () => {
  const env = await startTestServer({ name: 't17' });
  try {
    const { savings } = await env.cfoClient.listSavings();
    const oldCert = savings.find((s) => s.savingsCertificate).savingsCertificate;
    const oldKid = oldCert.kid;

    // Rotate active Ed25519 signing key
    const rot = await env.adminClient.rotateJwks();
    assert.notEqual(rot.activeKid, oldKid);
    assert.equal(rot.jwks.keys.length, 2);

    // Issue a new FFSH1 showback certificate under the NEW key
    const newCertRes = await env.cfoClient.certifyShowback({ scopeType: 'tenant', scopeKey: 'tnt_acme_ent' });
    assert.equal(newCertRes.certificate.kid, rot.activeKid);

    // BOTH old and new certificates verify offline against the rotated JWKS!
    const jwks = await env.cfoClient.getJwks();
    assert.equal(verifySavingsCertificate(oldCert.token, jwks).valid, true);
    assert.equal(verifyShowbackCertificate(newCertRes.certificate.token, jwks).valid, true);

    // Tampered token fails verification
    const tampered = `${newCertRes.certificate.token.slice(0, -4)}AAAA`;
    assert.equal(verifyShowbackCertificate(tampered, jwks).valid, false);
  } finally {
    await env.cleanup();
  }
});

test('18. AES-256-GCM AAD-bound EDP Contract Vault conceals ciphertext and catches tampering', async () => {
  const env = await startTestServer({ name: 't18' });
  try {
    const secretContent = 'CONFIDENTIAL-OPENAI-ENTERPRISE-DISCOUNT-22%-TIER-2026';
    const stored = await env.cfoClient.storeVaultDocument({
      title: 'OpenAI Enterprise Committed Token Addendum',
      docType: 'llm_rate_card',
      provider: 'OpenAI',
      commitmentAnnualUsd: 120000,
      content: secretContent
    });
    assert.equal(stored.content, undefined);

    // List view never leaks ciphertext or plaintext
    const list = await env.auditorClient.listVaultDocuments();
    const entry = list.documents.find((d) => d.id === stored.id);
    assert.ok(entry);
    assert.equal(entry.ciphertextBase64, undefined);

    const revealed = await env.cfoClient.revealVaultDocument(stored.id);
    assert.equal(revealed.content, secretContent);

    // Tamper stored authTag directly and verify GCM integrity failure
    const rawDoc = env.app.store.state.vaultDocuments.find((d) => d.id === stored.id);
    rawDoc.authTagHex = rawDoc.authTagHex.replace(/^.{2}/, rawDoc.authTagHex.startsWith('00') ? 'ff' : '00');
    await assert.rejects(
      () => env.cfoClient.revealVaultDocument(stored.id),
      (err) => err.status === 500 && err.code === 'VAULT_DECRYPT_INTEGRITY_FAILED'
    );
  } finally {
    await env.cleanup();
  }
});

test('19. Zero-downtime Vault KEK rotation re-wraps all documents while preserving exact plaintext', async () => {
  const env = await startTestServer({ name: 't19' });
  try {
    const beforeList = await env.adminClient.listVaultDocuments();
    const oldKeyId = beforeList.activeKeyId;
    const docId = beforeList.documents[0].id;
    const beforePlain = (await env.adminClient.revealVaultDocument(docId)).content;

    const rot = await env.adminClient.rotateVaultKey();
    assert.notEqual(rot.activeKeyId, oldKeyId);
    assert.equal(rot.rewrappedCount, beforeList.documents.length);

    const afterReveal = await env.adminClient.revealVaultDocument(docId);
    assert.equal(afterReveal.keyId, rot.activeKeyId);
    assert.equal(afterReveal.content, beforePlain);
  } finally {
    await env.cleanup();
  }
});

test('20. Zero-Leakage PIN-Gated Showback Portal (FFSP1) enforces PIN and isolates peer tenants', async () => {
  const env = await startTestServer({ name: 't20' });
  try {
    const created = await env.finopsClient.createPortal({
      scopeType: 'tenant',
      scopeKey: 'tnt_acme_ent',
      label: 'Acme Executive Showback',
      pin: '8921'
    });

    // Missing PIN -> 403 PIN_REQUIRED
    await assert.rejects(
      () => env.finopsClient.getPortalShowback(created.token),
      (err) => err.status === 403 && err.code === 'PIN_REQUIRED'
    );

    // Wrong PIN -> 403 PIN_INVALID
    await assert.rejects(
      () => env.finopsClient.getPortalShowback(created.token, '0000'),
      (err) => err.status === 403 && err.code === 'PIN_INVALID'
    );

    // Correct PIN -> scoped Acme showback only, ZERO leakage of HyperPrompt or other tenants
    const payload = await env.finopsClient.getPortalShowback(created.token, '8921');
    assert.equal(payload.scopeKey, 'tnt_acme_ent');
    assert.ok(payload.spend.fullyLoadedMicros > 0);
    const serialized = JSON.stringify(payload);
    assert.equal(serialized.includes('tnt_hyperprompt_ai'), false);
    assert.equal(serialized.includes('HyperPrompt'), false);
    assert.equal(serialized.includes('tnt_nordic_fin'), false);
    assert.equal(serialized.includes('mrrMicros'), false); // Internal SaaS margin secrets never leaked
  } finally {
    await env.cleanup();
  }
});

test('21. Instant Portal JTI revocation blocks access immediately', async () => {
  const env = await startTestServer({ name: 't21' });
  try {
    const created = await env.finopsClient.createPortal({
      scopeType: 'cost_center',
      scopeKey: 'data-infra',
      label: 'Data Infra Showback'
    });

    const okBefore = await env.finopsClient.getPortalShowback(created.token);
    assert.equal(okBefore.scopeKey, 'data-infra');

    const rev = await env.finopsClient.revokePortal(created.id);
    assert.equal(rev.revoked, true);

    await assert.rejects(
      () => env.finopsClient.getPortalShowback(created.token),
      (err) => err.status === 401 && err.code === 'TOKEN_REVOKED'
    );
  } finally {
    await env.cleanup();
  }
});

test('22. Certified Showback Statement (FFSH1) verifies offline and appears in scoped portal', async () => {
  const env = await startTestServer({ name: 't22' });
  try {
    const certRes = await env.cfoClient.certifyShowback({ scopeType: 'tenant', scopeKey: 'tnt_acme_ent' });
    assert.equal(certRes.certificate.certType, 'FFSH1');

    const jwks = await env.cfoClient.getJwks();
    const offline = verifyShowbackCertificate(certRes.certificate.token, jwks);
    assert.equal(offline.valid, true);
    assert.equal(offline.payload.scopeKey, 'tnt_acme_ent');

    const portalData = await env.finopsClient.getPortalShowback(
      env.app.seedInfo.demoPortalToken,
      env.app.seedInfo.demoPortalPin
    );
    assert.equal(portalData.certifiedStatement.certId, certRes.certificate.certId);
  } finally {
    await env.cleanup();
  }
});

test('23. Public FinOps Posture (FFPS1 Ed25519) & 1-Line Shadow-DOM Widget cross-origin headers', async () => {
  const env = await startTestServer({ name: 't23' });
  try {
    const posture = await env.adminClient.getPublicPosture();
    assert.equal(posture.focusStandard, 'FOCUS 1.0');
    assert.equal(posture.attestation.certType, 'FFPS1');

    const jwks = await env.adminClient.getJwks();
    const check = verifyPostureAttestation(posture.attestation.token, jwks);
    assert.equal(check.valid, true);
    assert.equal(check.payload.workspaceName, 'NimbusAI Cloud');

    const widgetRes = await fetch(`${env.baseUrl}/widget.js`);
    assert.equal(widgetRes.status, 200);
    assert.equal(widgetRes.headers.get('access-control-allow-origin'), '*');
    const widgetCode = await widgetRes.text();
    assert.ok(widgetCode.includes('attachShadow'));
  } finally {
    await env.cleanup();
  }
});

test('24. Strict SSRF Webhook Guard blocks loopback, RFC1918, metadata, IPv6, credentials & numeric IPs', async () => {
  const env = await startTestServer({ name: 't24', allowLocalTestWebhooks: false });
  try {
    const badTargets = [
      { url: 'http://127.0.0.1:8080/hook', code: 'SSRF_PRIVATE_HOST_BLOCKED' },
      { url: 'http://localhost:3000/hook', code: 'SSRF_PRIVATE_HOST_BLOCKED' },
      { url: 'http://169.254.169.254/latest/meta-data/', code: 'SSRF_METADATA_BLOCKED' },
      { url: 'http://10.0.0.5/internal', code: 'SSRF_PRIVATE_HOST_BLOCKED' },
      { url: 'http://192.168.1.10/admin', code: 'SSRF_PRIVATE_HOST_BLOCKED' },
      { url: 'http://[::1]:9000/hook', code: 'SSRF_PRIVATE_HOST_BLOCKED' },
      { url: 'https://user:pass@hooks.example.com/wh', code: 'SSRF_CREDENTIALS_BLOCKED' },
      { url: 'ftp://hooks.example.com/wh', code: 'SSRF_PROTOCOL_BLOCKED' },
      { url: 'http://2130706433/hook', code: 'SSRF_NUMERIC_HOST_BLOCKED' }
    ];

    for (const tc of badTargets) {
      await assert.rejects(
        () => env.adminClient.registerWebhook({ name: 'Bad Hook', url: tc.url }),
        (err) => err.status === 400 && err.code === tc.code,
        `Expected ${tc.url} to fail with ${tc.code}`
      );
    }
  } finally {
    await env.cleanup();
  }
});

test('25. Dual-Secret HMAC-SHA256 webhook delivery, rotation (v1+v0), and Express middleware verify', async () => {
  const env = await startTestServer({ name: 't25', allowLocalTestWebhooks: true });
  const received = [];
  const receiver = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({ headers: req.headers, rawBody: Buffer.concat(chunks).toString('utf8') });
      res.statusCode = 200;
      res.end('ok');
    });
  });
  await new Promise((resolve) => receiver.listen(0, '127.0.0.1', resolve));
  const receiverPort = receiver.address().port;

  try {
    const hook = await env.adminClient.registerWebhook({
      name: 'Kill-Switch Pager',
      url: `http://127.0.0.1:${receiverPort}/finops-hook`,
      events: ['*']
    });
    const oldSecret = hook.secret;
    const rotated = await env.adminClient.rotateWebhookSecret(hook.id);
    const newSecret = rotated.secret;
    assert.notEqual(newSecret, oldSecret);

    const testOut = await env.adminClient.testWebhook(hook.id);
    assert.equal(testOut.deliveries[0].status, 'DELIVERED');
    assert.equal(received.length, 1);

    const sigHeader = received[0].headers['x-finopsforge-signature'];
    assert.ok(sigHeader.includes('v1=') && sigHeader.includes('v0='));

    // Both NEW secret (v1) and PREVIOUS secret (v0) verify cleanly during grace window
    assert.equal(verifyWebhookSignature(received[0].rawBody, sigHeader, newSecret).matchedScheme, 'v1');
    assert.equal(verifyWebhookSignature(received[0].rawBody, sigHeader, oldSecret).matchedScheme, 'v0');

    // Express webhook middleware passes with valid signature and rejects invalid secret (401)
    const mw = finOpsForgeWebhookMiddleware({ secret: newSecret });
    let nextCalled = false;
    mw({ rawBody: received[0].rawBody, headers: received[0].headers }, {}, () => { nextCalled = true; });
    assert.equal(nextCalled, true);

    const badMw = finOpsForgeWebhookMiddleware({ secret: 'wrong-secret' });
    let rejectedStatus = 0;
    badMw(
      { rawBody: received[0].rawBody, headers: received[0].headers },
      { setHeader() {}, end() {}, set statusCode(v) { rejectedStatus = v; } },
      () => { assert.fail('Should not call next on invalid signature'); }
    );
    assert.equal(rejectedStatus, 401);
  } finally {
    await new Promise((resolve) => receiver.close(resolve));
    await env.cleanup();
  }
});

test('26. Idempotent 24h-cooldown Governance Sweep suppresses duplicate alert fatigue', async () => {
  const env = await startTestServer({ name: 't26' });
  try {
    const first = await env.finopsClient.runSweep(false);
    assert.ok(first.alertsEmittedCount >= 2); // breached budget + underwater tenant

    const second = await env.finopsClient.runSweep(false);
    assert.equal(second.alertsEmittedCount, 0);

    const forced = await env.finopsClient.runSweep(true);
    assert.ok(forced.alertsEmittedCount >= 2);
  } finally {
    await env.cleanup();
  }
});

test('27. SHA-256 Tamper-Evident Audit Chain detects any silent historical ledger mutation', async () => {
  const env = await startTestServer({ name: 't27' });
  try {
    const ok = await env.auditorClient.verifyAuditChain();
    assert.equal(ok.valid, true);
    assert.ok(ok.count >= 5);

    // Mutate entry #2 directly in store state
    env.app.store.state.auditLog[1].details.tampered = true;
    const tampered = await env.auditorClient.verifyAuditChain();
    assert.equal(tampered.valid, false);
    assert.equal(tampered.brokenAtSeq, 2);
  } finally {
    await env.cleanup();
  }
});

test('28. UTF-8 BOM Formula-Safe CSV exports preserve wire bytes [EF BB BF] and neutralize formulas', async () => {
  const env = await startTestServer({ name: 't28' });
  try {
    await env.finopsClient.ingestFocus({
      items: [{
        lineItemId: 'formula-injection-test',
        ChargePeriodStart: '2026-12-16',
        ProviderName: '=CMD|" /C calc"!A0',
        ServiceName: '+SUM(1,2)',
        ResourceId: '-1+1',
        ResourceName: '@HYPERLINK("http://evil.test")',
        BilledCost: '1.00',
        EffectiveCost: '1.00',
        Tags: { env: 'prod', owner: 'sec', cost_center: 'engineering' }
      }]
    });

    // Check raw HTTP wire bytes for UTF-8 BOM
    const rawRes = await fetch(`${env.baseUrl}/api/export/focus.csv`, {
      headers: { 'X-API-Key': env.keys.auditor }
    });
    const rawBuf = Buffer.from(await rawRes.arrayBuffer());
    assert.deepEqual([...rawBuf.subarray(0, 3)], [0xEF, 0xBB, 0xBF]);

    // Check SDK preserves leading BOM character \uFEFF and neutralizes all dangerous formula prefixes
    const csvText = await env.auditorClient.exportFocusCsv();
    assert.equal(csvText.charCodeAt(0), 0xFEFF);
    assert.ok(csvText.includes(`"'=CMD`));
    assert.ok(csvText.includes(`"'+SUM(1,2)"`));
    assert.ok(csvText.includes(`"'-1+1"`));
    assert.ok(csvText.includes(`"'@HYPERLINK`));

    const marginsCsv = await env.auditorClient.exportMarginsCsv();
    assert.equal(marginsCsv.charCodeAt(0), 0xFEFF);
    const savingsCsv = await env.auditorClient.exportSavingsCsv();
    assert.equal(savingsCsv.charCodeAt(0), 0xFEFF);
  } finally {
    await env.cleanup();
  }
});

test('29. Printable A4 CFO Board Pack HTML renders metrics and strictly escapes XSS payloads', async () => {
  const env = await startTestServer({ name: 't29' });
  try {
    await env.cfoClient.upsertTenant({
      id: 'tnt_xss_test',
      name: '<script>alert("xss")</script>Corp',
      planTier: 'Enterprise',
      mrrUsd: 5000,
      activeUsers: 10
    });

    const html = await env.cfoClient.exportBoardPackHtml();
    assert.ok(html.includes('FinOpsForge — CFO Cloud &amp; AI FinOps Board Pack'));
    assert.equal(html.includes('<script>alert("xss")</script>'), false);
    assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;Corp'));
  } finally {
    await env.cleanup();
  }
});

test('30. Strict CSP headers, zero inline handlers/styles/scripts hygiene, and UI-to-API route parity', async () => {
  const env = await startTestServer({ name: 't30' });
  try {
    const idxRes = await fetch(`${env.baseUrl}/`);
    assert.equal(idxRes.status, 200);
    assert.equal(idxRes.headers.get('content-security-policy'), STRICT_CSP);
    assert.equal(idxRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(idxRes.headers.get('x-frame-options'), 'DENY');

    for (const file of ['index.html', 'portal.html']) {
      const html = fs.readFileSync(path.join(PRODUCT_DIR, 'public', file), 'utf8');
      assert.equal(/\son[a-z]+\s*=/i.test(html), false, `${file} must have zero inline event handlers`);
      assert.equal(/\sstyle\s*=/i.test(html), false, `${file} must have zero inline style attributes`);
      assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false, `${file} must have zero inline script blocks`);
    }

    // Verify every API endpoint referenced in public/app.js exists in src/server.js
    const appJs = fs.readFileSync(path.join(PRODUCT_DIR, 'public', 'app.js'), 'utf8');
    const serverJs = fs.readFileSync(path.join(PRODUCT_DIR, 'src', 'server.js'), 'utf8');
    const staticEndpoints = [...appJs.matchAll(/['"`](\/api\/[a-z0-9\-/._]+)(?:\?[^'"`]*)?['"`]/g)]
      .map((m) => m[1])
      .filter((p) => !p.includes('${'));
    for (const ep of new Set(staticEndpoints)) {
      assert.ok(serverJs.includes(ep), `UI route ${ep} missing from src/server.js`);
    }
  } finally {
    await env.cleanup();
  }
});

test('31. Express requireWithinBudget middleware blocks triggered tenant (HTTP 402) and allows healthy tenant', async () => {
  const env = await startTestServer({ name: 't31' });
  try {
    const mw = requireWithinBudget(env.engClient);

    // Triggered tenant -> HTTP 402 BLOCK
    let blockedStatus = 0;
    let blockedBody = '';
    let blockedDecision = '';
    await mw(
      { headers: { 'x-tenant-id': 'tnt_hyperprompt_ai' } },
      {
        setHeader(k, v) { if (k === 'X-FinOpsForge-Decision') blockedDecision = v; },
        set statusCode(v) { blockedStatus = v; },
        end(body) { blockedBody = body; }
      },
      () => { assert.fail('Middleware must block triggered tenant'); }
    );
    assert.equal(blockedStatus, 402);
    assert.equal(blockedDecision, 'BLOCK');
    assert.equal(JSON.parse(blockedBody).code, 'BUDGET_KILL_SWITCH_TRIGGERED');

    // Healthy cost center -> calls next()
    let allowedNext = false;
    let allowedDecision = '';
    const reqObj = { headers: { 'x-cost-center': 'data-infra' } };
    await mw(
      reqObj,
      { setHeader(k, v) { if (k === 'X-FinOpsForge-Decision') allowedDecision = v; } },
      () => { allowedNext = true; }
    );
    assert.equal(allowedNext, true);
    assert.notEqual(allowedDecision, 'BLOCK');
    assert.equal(reqObj.finOpsBudgetGate.allowed, true);
  } finally {
    await env.cleanup();
  }
});

test('32. Official Async CLI executes summary, CI/CD budget-gate (exit 0 vs 2), verify-cert, and audit-verify', async () => {
  const env = await startTestServer({ name: 't32' });
  try {
    const common = ['--url', env.baseUrl, '--key', env.keys.admin];

    // summary
    const sumOut = await execFileAsync(process.execPath, [CLI_PATH, 'summary', ...common]);
    const parsedSum = JSON.parse(sumOut.stdout);
    assert.equal(parsedSum.workspace.name, 'NimbusAI Cloud');

    // budget-gate ALLOW -> exit 0
    const allowOut = await execFileAsync(process.execPath, [CLI_PATH, 'budget-gate', '--cost-center', 'data-infra', ...common]);
    assert.equal(JSON.parse(allowOut.stdout).allowed, true);

    // budget-gate BLOCK -> exit 2
    let exitCode = 0;
    let blockStdout = '';
    try {
      await execFileAsync(process.execPath, [CLI_PATH, 'budget-gate', '--tenant', 'tnt_hyperprompt_ai', ...common]);
    } catch (err) {
      exitCode = err.code;
      blockStdout = err.stdout;
    }
    assert.equal(exitCode, 2);
    assert.equal(JSON.parse(blockStdout).decision, 'BLOCK');

    // verify-cert offline via CLI
    const { savings } = await env.adminClient.listSavings();
    const certToken = savings.find((s) => s.savingsCertificate).savingsCertificate.token;
    const verOut = await execFileAsync(process.execPath, [CLI_PATH, 'verify-cert', '--token', certToken, '--type', 'FFSV1', ...common]);
    assert.equal(JSON.parse(verOut.stdout).valid, true);

    // audit-verify
    const audOut = await execFileAsync(process.execPath, [CLI_PATH, 'audit-verify', ...common]);
    assert.equal(JSON.parse(audOut.stdout).valid, true);
  } finally {
    await env.cleanup();
  }
});
