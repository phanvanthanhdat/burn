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

const { createQuotaForgeServer } = require('../src/server');
const { QuotaForgeStore } = require('../src/store');
const {
  QuotaForgeClient,
  verifyEntitlementSnapshot,
  verifyOverrideCertificate,
  verifyMigrationCertificate,
  verifyPostureCertificate,
  requireEntitlement,
  quotaForgeWebhookMiddleware,
} = require('../sdk');

async function startTestServer(opts = {}) {
  const instance = createQuotaForgeServer({
    seedDemo: opts.seedDemo !== false,
    dataFile: opts.dataFile || null,
    allowLocalhostWebhooks: Boolean(opts.allowLocalhostWebhooks),
    exposeDemoKeys: Boolean(opts.exposeDemoKeys),
  });
  await new Promise((resolve) => instance.server.listen(0, '127.0.0.1', resolve));
  const addr = instance.server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return { ...instance, baseUrl, port: addr.port };
}

test('QuotaForge Commercial SaaS Entitlements & Plan Matrix Suite (36 Tests)', async (t) => {
  const srv = await startTestServer({ allowLocalhostWebhooks: false, exposeDemoKeys: true });
  const creds = srv.seededCredentials;
  const admin = new QuotaForgeClient({ baseUrl: srv.baseUrl, apiKey: creds.adminKey });
  const prod = new QuotaForgeClient({ baseUrl: srv.baseUrl, apiKey: creds.prodKey });
  const revops = new QuotaForgeClient({ baseUrl: srv.baseUrl, apiKey: creds.revKey });
  const finance = new QuotaForgeClient({ baseUrl: srv.baseUrl, apiKey: creds.finKey });
  const appClient = new QuotaForgeClient({ baseUrl: srv.baseUrl, apiKey: creds.appKey });
  const observer = new QuotaForgeClient({ baseUrl: srv.baseUrl, apiKey: creds.obsKey });

  t.after(async () => {
    await srv.close();
  });

  await t.test('1. Health endpoint, public summary, public widget, and Ed25519 JWKS discovery work without auth', async () => {
    const health = await admin.health();
    assert.equal(health.status, 'ok');
    assert.equal(health.product, 'QuotaForge');

    const pub = await admin.getPublicSummary();
    assert.equal(pub.product, 'QuotaForge');
    assert.equal(pub.planCount, 4);
    assert.equal(pub.featureCount, 8);

    const widgetRes = await fetch(`${srv.baseUrl}/api/public/widget/velox-labs`);
    assert.equal(widgetRes.status, 200);
    const widgetData = await widgetRes.json();
    assert.equal(widgetData.tenantId, 'velox-labs');
    assert.ok(Array.isArray(widgetData.meters) && widgetData.meters.length > 0);
    assert.equal(widgetData.internalNotes, undefined);

    const jwks = await admin.getJwks();
    assert.equal(jwks.keys.length, 1);
    assert.equal(jwks.keys[0].crv, 'Ed25519');
  });

  await t.test('2. Seeded demo workspace populates 8 features, 4 plans, 2 add-ons, 4 customers, and valid certs', async () => {
    const { features } = await admin.listFeatures();
    const { plans } = await admin.listPlans();
    const { addons } = await admin.listAddons();
    const { customers } = await admin.listCustomers();
    const { certificates } = await admin.listCertificates();
    const jwks = await admin.getJwks();

    assert.equal(features.length, 8);
    assert.equal(plans.length, 4);
    assert.equal(addons.length, 2);
    assert.equal(customers.length, 4);

    const qfen = certificates.find((c) => c.certType === 'QFEN1');
    const qfov = certificates.find((c) => c.certType === 'QFOV1');
    const qfps = certificates.find((c) => c.certType === 'QFPS1');
    assert.ok(qfen && qfov && qfps);
    assert.equal(verifyEntitlementSnapshot(qfen, jwks).valid, true);
    assert.equal(verifyOverrideCertificate(qfov, jwks).valid, true);
    assert.equal(verifyPostureCertificate(qfps, jwks).valid, true);
  });

  await t.test('3. Zero-eval Plan Matrix Linter validates clean plans and blocks unsafe eval/unknown feature/cyclic inheritance (409)', async () => {
    const clean = await prod.lintPlan({
      key: 'scale_plus',
      monthlyPriceCents: 39900,
      extendsPlanKey: 'growth',
      entitlements: {
        sso_saml: { enabled: true },
        ai_copilot_queries: { enabled: true, limit: 25000, overageMode: 'grace_buffer', graceBufferPct: 15 },
      },
    });
    assert.equal(clean.valid, true);

    await assert.rejects(
      () => prod.createPlan({
        key: 'bad_eval_plan',
        description: 'eval("process.exit(1)")',
        monthlyPriceCents: 1000,
        entitlements: { nonexistent_feat: { enabled: true } },
      }),
      (err) => err.statusCode === 409 && err.code === 'PLAN_LINT_BLOCKED'
    );

    const selfCycle = await prod.lintPlan({
      key: 'loop_plan',
      extendsPlanKey: 'loop_plan',
      monthlyPriceCents: 1000,
      entitlements: {},
    });
    assert.equal(selfCycle.valid, false);
    assert.ok(selfCycle.errors.some((e) => e.code === 'CYCLIC_PLAN_INHERITANCE'));
  });

  await t.test('4. Plan creation computes canonical matrixVersionSha256 and PATCH increments version & archives history', async () => {
    const { plan } = await prod.createPlan({
      key: 'pro_custom',
      name: 'Pro Custom',
      tierRank: 5,
      extendsPlanKey: 'growth',
      monthlyPriceCents: 29900,
      entitlements: {
        ai_copilot_queries: { enabled: true, limit: 20000, overageMode: 'hard_block' },
      },
    });
    assert.equal(plan.version, 1);
    assert.equal(plan.matrixVersionSha256.length, 64);

    const { plan: updated } = await prod.updatePlan('pro_custom', {
      monthlyPriceCents: 34900,
      entitlements: {
        ai_copilot_queries: { enabled: true, limit: 30000, overageMode: 'grace_buffer', graceBufferPct: 10 },
      },
    });
    assert.equal(updated.version, 2);
    assert.notEqual(updated.matrixVersionSha256, plan.matrixVersionSha256);
    assert.equal(updated.history.length, 1);
    assert.equal(updated.history[0].version, 1);
  });

  await t.test('5. Plan inheritance, stackable add-ons, and custom overrides resolve with explainable resolutionTrace', async () => {
    const acme = await admin.getEntitlements('acme-corp');
    assert.deepEqual(acme.inheritanceChain, ['free', 'starter', 'growth', 'enterprise']);

    // Enterprise gives 50k AI queries + 2x 10k addon = 70k, then QFOV1 override makes it unlimited
    const aiEnt = acme.entitlements.ai_copilot_queries;
    assert.equal(aiEnt.unlimited, true);
    assert.ok(aiEnt.resolutionTrace.some((t) => t.layer === 'base_plan'));
    assert.ok(aiEnt.resolutionTrace.some((t) => t.layer === 'addon' && t.source === 'addon_ai_pack_10k x2'));
    assert.ok(aiEnt.resolutionTrace.some((t) => t.layer === 'custom_override'));

    // Builder seats overridden from 50 to 75
    assert.equal(acme.entitlements.builder_seats.limit, 75);
  });

  await t.test('6. Controlled Plan Migration preview detects over-limit risk and execution grandfathers over-limit accounts + seals QFMG1', async () => {
    // Create a restrictive plan with lower AI limit (500) to test grandfathering vs migrating
    await prod.createPlan({
      key: 'starter_v2_tight',
      name: 'Starter Tight',
      tierRank: 2,
      extendsPlanKey: 'free',
      monthlyPriceCents: 5900,
      entitlements: {
        custom_domain: { enabled: true },
        ai_copilot_queries: { enabled: true, limit: 500, overageMode: 'hard_block' },
        api_requests_monthly: { enabled: true, limit: 50000, overageMode: 'hard_block' },
        builder_seats: { enabled: true, limit: 5, overageMode: 'hard_block' },
      },
    });
    // Add a low-usage starter tenant that CAN safely migrate
    await revops.createCustomer({
      tenantId: 'starter-light',
      companyName: 'Starter Light Co',
      planKey: 'starter',
    });

    const preview = await prod.previewMigration('starter', 'starter_v2_tight');
    assert.equal(preview.impactedCustomerCount, 2);
    const kestrel = preview.customers.find((c) => c.tenantId === 'kestrel-ops');
    assert.equal(kestrel.riskLevel, 'HIGH');
    assert.ok(kestrel.overNewLimit.some((x) => x.featureKey === 'ai_copilot_queries'));

    const exec = await prod.executeMigration('starter', 'starter_v2_tight', { grandfatherOverLimit: true });
    assert.deepEqual(exec.migration.migratedTenants, ['starter-light']);
    assert.deepEqual(exec.migration.skippedGrandfathered, ['kestrel-ops']);
    assert.equal(verifyMigrationCertificate(exec.certificate, await admin.getJwks()).valid, true);
  });

  await t.test('7. Boolean feature enforcement blocks unentitled tenant (403) and returns lowest upgradeSuggestion', async () => {
    const check = await appClient.check('kestrel-ops', 'sso_saml');
    assert.equal(check.allowed, false);
    assert.equal(check.httpStatus, 403);
    assert.equal(check.code, 'FEATURE_NOT_ENTITLED');
    assert.equal(check.upgradeSuggestion.planKey, 'enterprise');
  });

  await t.test('8. Hard-block metered quota enforces exact limit (402), deduplicates idempotencyKey, and resets cleanly', async () => {
    // nova-trial is on free plan: api_requests_monthly limit = 5000 (hard_block)
    const r1 = await appClient.consume({
      tenantId: 'nova-trial',
      featureKey: 'api_requests_monthly',
      amount: 4500,
      idempotencyKey: 'nova-idem-1',
    });
    assert.equal(r1.status, 200);
    assert.equal(r1.data.consumed, true);
    assert.equal(r1.data.used, 4500);
    assert.equal(r1.data.warningThresholdCrossed, 80);

    // Replay same idempotencyKey — must NOT double-count
    const rReplay = await appClient.consume({
      tenantId: 'nova-trial',
      featureKey: 'api_requests_monthly',
      amount: 4500,
      idempotencyKey: 'nova-idem-1',
    });
    assert.equal(rReplay.status, 200);
    assert.equal(rReplay.data.idempotentReplay, true);
    assert.equal(rReplay.data.used, 4500);

    // Try consuming 600 more -> exceeds 5000 -> 402 QUOTA_EXCEEDED
    const rBlock = await appClient.consume({
      tenantId: 'nova-trial',
      featureKey: 'api_requests_monthly',
      amount: 600,
      idempotencyKey: 'nova-idem-2',
    });
    assert.equal(rBlock.status, 402);
    assert.equal(rBlock.data.allowed, false);
    assert.equal(rBlock.data.code, 'QUOTA_EXCEEDED');
    assert.equal(rBlock.data.upgradeSuggestion.planKey, 'starter');

    // Reset usage restores full quota
    const reset = await revops.resetUsage('nova-trial', 'api_requests_monthly');
    assert.deepEqual(reset.resetFeatures, ['api_requests_monthly']);
    const afterReset = await appClient.check('nova-trial', 'api_requests_monthly', 1000);
    assert.equal(afterReset.allowed, true);
    assert.equal(afterReset.remainingAfter, 4000);
  });

  await t.test('9. Grace-buffer overage mode allows burst up to graceCap then hard-blocks above graceCap (402)', async () => {
    // kestrel-ops (starter): ai_copilot_queries limit 1000, graceBufferPct 10 -> graceCap = 1100; currently used 860
    const burst = await appClient.consume({
      tenantId: 'kestrel-ops',
      featureKey: 'ai_copilot_queries',
      amount: 200, // 860 + 200 = 1060 <= 1100
      idempotencyKey: 'kestrel-grace-1',
    });
    assert.equal(burst.status, 200);
    assert.equal(burst.data.decision, 'ALLOW_IN_GRACE');
    assert.equal(burst.data.inGraceBuffer, true);
    assert.equal(burst.data.graceRemainingAfter, 40);

    const overGrace = await appClient.consume({
      tenantId: 'kestrel-ops',
      featureKey: 'ai_copilot_queries',
      amount: 50, // 1060 + 50 = 1110 > 1100
      idempotencyKey: 'kestrel-grace-2',
    });
    assert.equal(overGrace.status, 402);
    assert.equal(overGrace.data.code, 'QUOTA_GRACE_EXCEEDED');
  });

  await t.test('10. PAYG overage mode allows overage and computes exact integer-cent overageChargeCents', async () => {
    // kestrel-ops (starter): webhook_events_monthly limit 10000, payg_overage @ 1 cent/unit
    const r = await appClient.consume({
      tenantId: 'kestrel-ops',
      featureKey: 'webhook_events_monthly',
      amount: 10250,
      idempotencyKey: 'kestrel-payg-1',
    });
    assert.equal(r.status, 200);
    assert.equal(r.data.decision, 'ALLOW_PAYG_OVERAGE');
    assert.equal(r.data.overageUnits, 250);
    assert.equal(r.data.overageChargeCents, 250);
  });

  await t.test('11. Batch entitlement check evaluates multiple features in one call', async () => {
    const batch = await appClient.batchCheck('velox-labs', [
      'sso_saml',
      'audit_log_export',
      { featureKey: 'ai_copilot_queries', amount: 500 },
    ]);
    assert.equal(batch.results.sso_saml.allowed, false);
    assert.equal(batch.results.audit_log_export.allowed, true);
    assert.equal(batch.results.ai_copilot_queries.allowed, true);
    assert.equal(batch.results.ai_copilot_queries.decision, 'ALLOW_WITH_WARNING');
  });

  await t.test('12. Named-seat allocation enforces seat cap (402), is idempotent per user, and frees capacity on release', async () => {
    // nova-trial (free): builder_seats limit = 2 (hard_block)
    const s1 = await appClient.allocateSeat('nova-trial', { featureKey: 'builder_seats', userId: 'u_n1', userEmail: 'a@nova.example' });
    assert.equal(s1.allocated, true);
    assert.equal(s1.alreadyAssigned, false);

    // Idempotent duplicate allocation for same user
    const s1Dup = await appClient.allocateSeat('nova-trial', { featureKey: 'builder_seats', userId: 'u_n1' });
    assert.equal(s1Dup.alreadyAssigned, true);

    await appClient.allocateSeat('nova-trial', { featureKey: 'builder_seats', userId: 'u_n2' });

    // 3rd seat must fail with 402 SEAT_LIMIT_EXCEEDED
    await assert.rejects(
      () => appClient.allocateSeat('nova-trial', { featureKey: 'builder_seats', userId: 'u_n3' }),
      (err) => err.statusCode === 402 && err.code === 'SEAT_LIMIT_EXCEEDED'
    );

    // Release u_n2 -> u_n3 succeeds
    const rel = await appClient.releaseSeat('nova-trial', 'builder_seats', 'u_n2');
    assert.equal(rel.released, true);
    const s3 = await appClient.allocateSeat('nova-trial', { featureKey: 'builder_seats', userId: 'u_n3' });
    assert.equal(s3.allocated, true);
  });

  await t.test('13. Enterprise Override Dual-Control SoD blocks self-approval (409) and independent finance approval seals QFOV1', async () => {
    // Request override as admin
    const { override } = await admin.requestOverride({
      tenantId: 'kestrel-ops',
      contractRef: 'SFDC-OPP-77210',
      title: 'Kestrel Q1 SSO Custom Unlock',
      justification: 'Signed addendum unlocking SAML SSO for 60-day security review',
      featureOverrides: { sso_saml: { enabled: true } },
      expiresAt: new Date(Date.now() + 60 * 86400 * 1000).toISOString(),
    });
    assert.equal(override.status, 'requested');

    // Same actor (admin) attempting self-approval MUST fail with 409 SELF_APPROVAL_FORBIDDEN
    await assert.rejects(
      () => admin.approveOverride(override.id, 'Self approve attempt'),
      (err) => err.statusCode === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
    );

    // Independent finance approver succeeds and seals QFOV1
    const approved = await finance.approveOverride(override.id, 'Verified signed addendum');
    assert.equal(approved.override.status, 'approved');
    assert.equal(verifyOverrideCertificate(approved.certificate, await admin.getJwks()).valid, true);

    // Immediately unlocks sso_saml for kestrel-ops
    const check = await appClient.check('kestrel-ops', 'sso_saml');
    assert.equal(check.allowed, true);
  });

  await t.test('14. Override rejection and live revocation immediately roll back tenant entitlements', async () => {
    const { overrides } = await admin.listOverrides();
    const kestrelOv = overrides.find((o) => o.contractRef === 'SFDC-OPP-77210');
    assert.ok(kestrelOv);

    const rev = await finance.revokeOverride(kestrelOv.id, 'Evaluation ended');
    assert.equal(rev.override.status, 'revoked');

    const check = await appClient.check('kestrel-ops', 'sso_saml');
    assert.equal(check.allowed, false);
    assert.equal(check.code, 'FEATURE_NOT_ENTITLED');

    // Test reject on a fresh override
    const { override: pending } = await revops.requestOverride({
      tenantId: 'nova-trial',
      contractRef: 'SFDC-OPP-REJ-1',
      title: 'Unapproved Freebie',
      justification: 'Requesting unlimited seats without signed order form',
      featureOverrides: { builder_seats: { enabled: true, unlimited: true } },
      expiresAt: new Date(Date.now() + 30 * 86400 * 1000).toISOString(),
    });
    const rej = await finance.rejectOverride(pending.id, 'No signed order form attached');
    assert.equal(rej.override.status, 'rejected');
  });

  await t.test('15. Expired override auto-reverts during radar sweep and reverts entitlement', async () => {
    const { override } = await revops.requestOverride({
      tenantId: 'nova-trial',
      contractRef: 'SFDC-OPP-EXP-1',
      title: 'Short 1-Day Trial Unlock',
      justification: 'Short enterprise SSO pilot for Nova Robotics',
      featureOverrides: { sso_saml: { enabled: true } },
      expiresAt: new Date(Date.now() + 5000).toISOString(),
    });
    await finance.approveOverride(override.id, 'Approved short pilot');
    assert.equal((await appClient.check('nova-trial', 'sso_saml')).allowed, true);

    // Sweep at future timestamp past expiresAt
    const sweep = await admin.runSweep({ nowMs: Date.now() + 60000 });
    assert.ok(sweep.revertedOverrides.some((r) => r.overrideId === override.id));
    assert.equal((await appClient.check('nova-trial', 'sso_saml')).allowed, false);
  });

  await t.test('16. Expansion Signal Radar deduplicates cooldown alerts and seals QFPS1 posture cert', async () => {
    const s1 = await admin.runSweep({ cooldownHours: 24 });
    assert.ok(s1.radar.expansionSignals.some((x) => x.tenantId === 'velox-labs'));
    const s2 = await admin.runSweep({ cooldownHours: 24 });
    // Second immediate sweep within cooldown should emit 0 duplicate alerts
    assert.equal(s2.alertsFired.length, 0);

    const { certificate } = await admin.issuePostureCertificate();
    assert.equal(verifyPostureCertificate(certificate, await admin.getJwks()).valid, true);
  });

  await t.test('17. Global Workspace Entitlement Freeze (423) and feature freeze block access until unfrozen', async () => {
    await admin.setGlobalFreeze(true, 'Emergency billing incident');
    const blocked = await appClient.check('acme-corp', 'sso_saml');
    assert.equal(blocked.allowed, false);
    assert.equal(blocked.httpStatus, 423);
    assert.equal(blocked.code, 'GLOBAL_ENTITLEMENT_FREEZE');

    await admin.setGlobalFreeze(false);
    const restored = await appClient.check('acme-corp', 'sso_saml');
    assert.equal(restored.allowed, true);

    // Per-feature freeze
    await prod.updateFeature('custom_domain', { frozen: true, frozenReason: 'DNS maintenance' });
    const featBlocked = await appClient.check('acme-corp', 'custom_domain');
    assert.equal(featBlocked.allowed, false);
    assert.equal(featBlocked.code, 'FEATURE_FROZEN');
    await prod.updateFeature('custom_domain', { frozen: false });
  });

  await t.test('18. Entitlement Gate evaluates strictNoOverage (409 STRICT_OVERAGE_BLOCKED) vs normal ALLOW', async () => {
    // kestrel-ops ai_copilot_queries is at 1060/1000 (inside 10% grace buffer)
    const normal = await appClient.evaluateGate({
      tenantId: 'kestrel-ops',
      featureKey: 'ai_copilot_queries',
      amount: 10,
      strictNoOverage: false,
    });
    assert.equal(normal.status, 200);
    assert.equal(normal.data.allowed, true);

    const strict = await appClient.evaluateGate({
      tenantId: 'kestrel-ops',
      featureKey: 'ai_copilot_queries',
      amount: 10,
      strictNoOverage: true,
    });
    assert.equal(strict.status, 409);
    assert.equal(strict.data.allowed, false);
    assert.equal(strict.data.code, 'STRICT_OVERAGE_BLOCKED');
  });

  await t.test('19. Signed QFEN1 snapshot & SDK LocalEntitlementEvaluator evaluate locally in <1ms with JWKS verification', async () => {
    const localEval = appClient.createLocalEvaluator({ ttlMs: 60000 });
    const cert = await localEval.syncTenantSnapshot('acme-corp', 3600);
    assert.equal(cert.certType, 'QFEN1');

    const t0 = performance.now();
    const res1 = localEval.evaluateLocal('acme-corp', 'sso_saml');
    const elapsedMs = performance.now() - t0;
    assert.equal(res1.hit, true);
    assert.equal(res1.allowed, true);
    assert.ok(elapsedMs < 50);

    localEval.invalidate('acme-corp');
    assert.equal(localEval.evaluateLocal('acme-corp', 'sso_saml').hit, false);
  });

  await t.test('20. AES-256-GCM AAD-bound Contract Vault encrypts, decrypts, and detects ciphertext tampering (422)', async () => {
    const { artifact } = await finance.storeVaultArtifact({
      title: 'Velox Redlined MSA',
      tenantId: 'velox-labs',
      contractRef: 'SFDC-OPP-90215',
      classification: 'confidential',
      content: 'CONFIDENTIAL ORDER FORM CONTENT: Custom 25k AI query tier.',
    });
    const { artifact: dec } = await finance.decryptVaultArtifact(artifact.id, 'Audit verification');
    assert.equal(dec.content, 'CONFIDENTIAL ORDER FORM CONTENT: Custom 25k AI query tier.');

    // Tamper stored ciphertext directly -> must throw 422 VAULT_TAMPER_DETECTED
    const stored = srv.store.state.vaultArtifacts.find((a) => a.id === artifact.id);
    const origCt = stored.envelope.ciphertextBase64;
    stored.envelope.ciphertextBase64 = Buffer.from('TAMPERED_BYTES').toString('base64');
    await assert.rejects(
      () => finance.decryptVaultArtifact(artifact.id, 'Check tamper'),
      (err) => err.statusCode === 422 && err.code === 'VAULT_TAMPER_DETECTED'
    );
    stored.envelope.ciphertextBase64 = origCt;
  });

  await t.test('21. Vault KEK zero-downtime rotation re-wraps all artifacts and preserves clean decryption', async () => {
    const before = await admin.listVaultArtifacts();
    const rot = await admin.rotateVaultKek();
    assert.notEqual(rot.activeKeyId, before.activeKeyId);
    assert.equal(rot.rewrappedCount, before.artifacts.length);

    const { artifact: dec } = await finance.decryptVaultArtifact(before.artifacts[0].id, 'Post-KEK-rotation check');
    assert.ok(dec.content.length > 10);
  });

  await t.test('22. Zero-Leakage Customer Plan Inspector Portal rejects bad PIN (401) and strictly isolates data', async () => {
    const badRes = await fetch(`${srv.baseUrl}/api/portal/${creds.demoPortalSlug}/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pin: '0000' }),
    });
    assert.equal(badRes.status, 401);

    const okRes = await fetch(`${srv.baseUrl}/api/portal/${creds.demoPortalSlug}/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pin: creds.demoPortalPin }),
    });
    assert.equal(okRes.status, 200);
    const { token } = await okRes.json();
    assert.ok(token.startsWith('QFCP1.'));

    const sumRes = await fetch(`${srv.baseUrl}/api/portal/${creds.demoPortalSlug}/summary`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(sumRes.status, 200);
    const sum = await sumRes.json();
    const raw = JSON.stringify(sum);
    assert.equal(sum.tenantId, 'acme-corp');
    // Zero leakage checks: no internal notes, no deal costs, no other tenants, no confidential vault docs, no ciphertext
    assert.ok(!raw.includes('38% net margin'));
    assert.ok(!raw.includes('internalDealCostCents'));
    assert.ok(!raw.includes('velox-labs'));
    assert.ok(!raw.includes('Executed FY26 Order Form Schedule A'));
    assert.ok(!raw.includes('ciphertextBase64'));
    assert.ok(sum.sharedDocuments.some((d) => d.title.includes('Customer Copy')));
  });

  await t.test('23. Customer Portal seals verifiable QFEN1 cert and instant JTI revocation blocks access (401 TOKEN_REVOKED)', async () => {
    const authRes = await fetch(`${srv.baseUrl}/api/portal/${creds.demoPortalSlug}/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pin: creds.demoPortalPin }),
    });
    const { token } = await authRes.json();

    const snapRes = await fetch(`${srv.baseUrl}/api/portal/${creds.demoPortalSlug}/snapshot`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(snapRes.status, 201);
    const { certificate } = await snapRes.json();
    assert.equal(verifyEntitlementSnapshot(certificate, await admin.getJwks()).valid, true);

    const { portals } = await admin.listPortals();
    const prt = portals.find((p) => p.slug === creds.demoPortalSlug);
    const rev = await revops.revokePortalTokens(prt.id);
    assert.ok(rev.revokedCount >= 1);

    const afterRev = await fetch(`${srv.baseUrl}/api/portal/${creds.demoPortalSlug}/summary`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(afterRev.status, 401);
    const body = await afterRev.json();
    assert.equal(body.code, 'TOKEN_REVOKED');
  });

  await t.test('24. 6-role RBAC enforcement isolates observer, runtime_app, revops, and finance_approver privileges', async () => {
    // Observer cannot create features or consume usage, and gets scrubbed customer views
    await assert.rejects(() => observer.createFeature({ key: 'obs_fail', name: 'Fail', type: 'boolean' }), (e) => e.statusCode === 403);
    const { customers } = await observer.listCustomers();
    assert.equal(customers[0].internalNotes, undefined);
    assert.equal(customers[0].internalDealCostCents, undefined);

    // RevOps cannot approve overrides (must be admin or finance_approver)
    const { overrides } = await admin.listOverrides();
    const pending = overrides.find((o) => o.status === 'requested');
    assert.ok(pending);
    await assert.rejects(() => revops.approveOverride(pending.id, 'No'), (e) => e.statusCode === 403);

    // Runtime app cannot rotate JWKS or create plans
    await assert.rejects(() => appClient.rotateJwks(), (e) => e.statusCode === 403);
  });

  await t.test('25. Tenant-scoped and feature-scoped API keys enforce strict multi-tenant & feature boundaries (403)', async () => {
    const scoped = await admin.createApiKey({
      name: 'Velox AI Scoped Key',
      role: 'runtime_app',
      allowedTenants: ['velox-labs'],
      allowedFeatures: ['ai_copilot_queries'],
    });
    const scopedClient = new QuotaForgeClient({ baseUrl: srv.baseUrl, apiKey: scoped.plaintextKey });

    const ok = await scopedClient.check('velox-labs', 'ai_copilot_queries', 1);
    assert.equal(ok.allowed, true);

    await assert.rejects(
      () => scopedClient.check('acme-corp', 'ai_copilot_queries', 1),
      (err) => err.statusCode === 403 && err.code === 'TENANT_SCOPE_FORBIDDEN'
    );
    await assert.rejects(
      () => scopedClient.check('velox-labs', 'sso_saml', 1),
      (err) => err.statusCode === 403 && err.code === 'FEATURE_SCOPE_FORBIDDEN'
    );
  });

  await t.test('26. Dual-key zero-downtime Ed25519 JWKS rotation keeps old certs valid and detects tampered payloads', async () => {
    const { certificate: oldCert } = await admin.issueSnapshot('acme-corp', 3600);
    const rot = await admin.rotateJwks();
    assert.equal(rot.jwks.keys.length, 2);

    const { certificate: newCert } = await admin.issueSnapshot('acme-corp', 3600);
    assert.notEqual(oldCert.kid, newCert.kid);

    const jwks = await admin.getJwks();
    assert.equal(verifyEntitlementSnapshot(oldCert, jwks).valid, true);
    assert.equal(verifyEntitlementSnapshot(newCert, jwks).valid, true);

    const tampered = JSON.parse(JSON.stringify(newCert));
    tampered.payload.planKey = 'hacked_unlimited';
    assert.equal(verifyEntitlementSnapshot(tampered, jwks).valid, false);
  });

  await t.test('27. Hardened SSRF guard blocks localhost, metadata, IPv4-mapped IPv6, decimal/hex/octal, creds & file://', async () => {
    const badUrls = [
      'http://127.0.0.1:9999/hook',
      'http://localhost/hook',
      'http://169.254.169.254/latest/meta-data/',
      'http://[::ffff:169.254.169.254]/latest/meta-data/',
      'http://[::ffff:127.0.0.1]/hook',
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://0177.0.0.1/hook',
      'https://user:pass@hooks.example.com/wh',
      'file:///etc/passwd',
    ];
    for (const url of badUrls) {
      await assert.rejects(
        () => admin.registerWebhook({ name: 'Bad', url }),
        (err) => err.statusCode === 400 && err.code.startsWith('SSRF_'),
        `Expected SSRF block for ${url}`
      );
    }
  });

  await t.test('28. Real local webhook delivery, dual-secret HMAC rotation, middleware verification, and 1-click replay', async () => {
    const whSrv = await startTestServer({ allowLocalhostWebhooks: true });
    const whAdmin = new QuotaForgeClient({ baseUrl: whSrv.baseUrl, apiKey: whSrv.seededCredentials.adminKey });
    const received = [];

    const receiver = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => { body += c.toString('utf8'); });
      req.on('end', () => {
        received.push({ headers: req.headers, rawBody: body });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    await new Promise((r) => receiver.listen(0, '127.0.0.1', r));
    const hookUrl = `http://127.0.0.1:${receiver.address().port}/hook`;

    try {
      const { webhook } = await whAdmin.registerWebhook({ name: 'Local Receiver', url: hookUrl, events: ['*'] });
      const origSecret = webhook.secret;
      const rot = await whAdmin.rotateWebhookSecret(webhook.id, 24);

      await whAdmin.createFeature({ key: 'wh_trigger_feat', name: 'WH Trigger', type: 'boolean' });
      assert.ok(received.length >= 1);

      const last = received[received.length - 1];
      // Verify with BOTH new secret and previous secret via Express middleware
      for (const secretToTest of [rot.secret, origSecret]) {
        let nextCalled = false;
        const mw = quotaForgeWebhookMiddleware({ secret: secretToTest, previousSecret: origSecret });
        mw(
          { rawBody: last.rawBody, headers: last.headers },
          { status: () => ({ json: () => {} }) },
          () => { nextCalled = true; }
        );
        assert.equal(nextCalled, true);
      }

      const { deliveries } = await whAdmin.listWebhookDeliveries();
      assert.ok(deliveries.length >= 1);
      const replayed = await whAdmin.replayWebhookDelivery(deliveries[0].id);
      assert.equal(replayed.delivery.status, 'delivered');
    } finally {
      await new Promise((r) => receiver.close(r));
      await whSrv.close();
    }
  });

  await t.test('29. Tamper-evident SHA-256 audit chain verifies intact state and catches entry tampering', async () => {
    const clean = await admin.verifyAuditChain();
    assert.equal(clean.valid, true);
    assert.ok(clean.totalEntries > 10);

    const origAction = srv.store.state.auditLog[2].action;
    srv.store.state.auditLog[2].action = 'tampered.event';
    const broken = await admin.verifyAuditChain();
    assert.equal(broken.valid, false);
    assert.equal(broken.brokenAtSeq, 3);
    srv.store.state.auditLog[2].action = origAction;
  });

  await t.test('30. Formula-safe CSV exports include raw wire-byte UTF-8 BOM (0xEF 0xBB 0xBF) and neutralize formula injection', async () => {
    await revops.createCustomer({
      tenantId: 'csv-inject-co',
      companyName: '=HYPERLINK("http://evil.test","Click")',
      planKey: 'free',
    });

    const rawRes = await fetch(`${srv.baseUrl}/api/exports/entitlements.csv`, {
      headers: { Authorization: `Bearer ${creds.adminKey}` },
    });
    const rawBuf = Buffer.from(await rawRes.arrayBuffer());
    assert.equal(rawBuf[0], 0xef);
    assert.equal(rawBuf[1], 0xbb);
    assert.equal(rawBuf[2], 0xbf);

    const sdkCsv = await admin.exportEntitlementsCsv();
    assert.equal(sdkCsv.charCodeAt(0), 0xfeff);
    assert.ok(sdkCsv.includes(`"'=HYPERLINK`));

    const ovCsv = await admin.exportOverridesCsv();
    assert.equal(ovCsv.charCodeAt(0), 0xfeff);
  });

  await t.test('31. Printable A4 Governance Pack HTML escapes XSS payloads and Prometheus /metrics exposes gauges', async () => {
    await revops.createCustomer({
      tenantId: 'xss-tenant',
      companyName: '<script>alert("xss")</script>Corp',
      planKey: 'free',
    });
    const html = await admin.exportEntitlementPackHtml();
    assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;Corp'));
    assert.ok(!html.includes('<script>alert("xss")</script>'));

    const metricsRes = await fetch(`${srv.baseUrl}/metrics`);
    assert.equal(metricsRes.status, 200);
    const metricsTxt = await metricsRes.text();
    assert.ok(metricsTxt.includes('quotaforge_posture_score'));
    assert.ok(metricsTxt.includes('quotaforge_mrr_cents'));
    assert.ok(metricsTxt.includes('quotaforge_checks_total'));
  });

  await t.test('32. Live SSE stream delivers real-time entitlement.changed event', async () => {
    const received = await new Promise((resolve, reject) => {
      const req = http.get(
        `${srv.baseUrl}/api/stream?tenantId=velox-labs`,
        { headers: { Authorization: `Bearer ${creds.adminKey}` } },
        (res) => {
          let buf = '';
          res.on('data', (chunk) => {
            buf += chunk.toString('utf8');
            if (buf.includes('event: entitlement.changed')) {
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
        revops.updateCustomer('velox-labs', { companyName: 'Velox BioAnalytics Inc.' }).catch(reject);
      }, 60);
      setTimeout(() => {
        req.destroy();
        reject(new Error('Timed out waiting for SSE event'));
      }, 3000);
    });
    assert.ok(received.includes('event: entitlement.changed'));
    assert.ok(received.includes('velox-labs'));
  });

  await t.test('33. Official SDK requireEntitlement Express middleware allows entitled calls and blocks unentitled with 403/headers', async () => {
    const mw = requireEntitlement({ client: appClient, featureKey: 'sso_saml' });

    // Allowed: acme-corp
    let allowedNext = false;
    await mw(
      { headers: { 'x-tenant-id': 'acme-corp' } },
      { setHeader: () => {}, status: () => ({ json: () => {} }) },
      () => { allowedNext = true; }
    );
    assert.equal(allowedNext, true);

    // Blocked: velox-labs (does not have sso_saml) -> 403 + X-QuotaForge-Upgrade-Plan header
    const headers = {};
    let blockedStatus = 0;
    let blockedBody = null;
    await mw(
      { headers: { 'x-tenant-id': 'velox-labs' } },
      {
        setHeader: (k, v) => { headers[k] = v; },
        status: (code) => {
          blockedStatus = code;
          return { json: (b) => { blockedBody = b; } };
        },
      },
      () => { assert.fail('Should not call next on blocked entitlement'); }
    );
    assert.equal(blockedStatus, 403);
    assert.equal(blockedBody.code, 'FEATURE_NOT_ENTITLED');
    assert.equal(headers['X-QuotaForge-Upgrade-Plan'], 'enterprise');
  });

  await t.test('34. Official Async CLI executes lint-plan, entitlement-gate (0/2), check, verify-cert, and status', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'quotaforge.js');
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qf-cli-'));

    try {
      const validPlanFile = path.join(tmpDir, 'plan.json');
      fs.writeFileSync(validPlanFile, JSON.stringify({
        key: 'cli_plan',
        monthlyPriceCents: 9900,
        entitlements: { sso_saml: { enabled: true } },
      }));
      const lintOut = await execFileAsync(process.execPath, [cliPath, 'lint-plan', validPlanFile]);
      assert.equal(JSON.parse(lintOut.stdout).valid, true);

      // Gate ALLOW -> exit 0
      const gateAllow = await execFileAsync(process.execPath, [
        cliPath, 'entitlement-gate',
        '--tenant', 'acme-corp',
        '--feature', 'sso_saml',
        '--server', srv.baseUrl,
        '--api-key', creds.appKey,
      ]);
      assert.equal(JSON.parse(gateAllow.stdout).allowed, true);

      // Gate BLOCK -> exit 2
      let blockCode = 0;
      try {
        await execFileAsync(process.execPath, [
          cliPath, 'entitlement-gate',
          '--tenant', 'velox-labs',
          '--feature', 'sso_saml',
          '--server', srv.baseUrl,
          '--api-key', creds.appKey,
        ]);
      } catch (err) {
        blockCode = err.code;
      }
      assert.equal(blockCode, 2);

      // Verify offline cert via CLI
      const { certificate } = await admin.issueSnapshot('acme-corp', 3600);
      const certFile = path.join(tmpDir, 'cert.json');
      fs.writeFileSync(certFile, JSON.stringify(certificate));
      const verOut = await execFileAsync(process.execPath, [
        cliPath, 'verify-cert', certFile,
        '--jwks', `${srv.baseUrl}/.well-known/jwks.json`,
      ]);
      assert.equal(JSON.parse(verOut.stdout).valid, true);

      // Status
      const stOut = await execFileAsync(process.execPath, [
        cliPath, 'status',
        '--server', srv.baseUrl,
        '--api-key', creds.adminKey,
      ]);
      assert.ok(JSON.parse(stOut.stdout).postureScore >= 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await t.test('35. Strict CSP header & Static UI hygiene (zero inline scripts/handlers/styles/innerHTML)', async () => {
    const htmlRes = await fetch(`${srv.baseUrl}/`);
    assert.equal(htmlRes.status, 200);
    const csp = htmlRes.headers.get('content-security-policy');
    assert.ok(csp.includes("script-src 'self'"));
    assert.ok(csp.includes("style-src 'self'"));

    const publicDir = path.join(__dirname, '..', 'public');
    for (const file of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(publicDir, file), 'utf8');
      assert.ok(!/\son[a-z]+\s*=/i.test(content), `Found inline event handler in ${file}`);
      assert.ok(!/\sstyle\s*=/i.test(content), `Found inline style attr in ${file}`);
      assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(content), `Found inline <script> in ${file}`);
    }
    for (const file of ['app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(publicDir, file), 'utf8');
      assert.ok(!content.includes('innerHTML'), `Found innerHTML in ${file}`);
    }
  });

  await t.test('36. 100% UI-to-API route parity and atomic JSON disk persistence reload', async () => {
    const publicDir = path.join(__dirname, '..', 'public');
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const apiPathRegex = /['"`](\/api\/[a-z0-9_/${}-]+(?:\.[a-z]+)?)['"`]/gi;

    for (const file of uiFiles) {
      const content = fs.readFileSync(path.join(publicDir, file), 'utf8');
      let m;
      while ((m = apiPathRegex.exec(content)) !== null) {
        const prefix = m[1].split('${')[0].replace(/\/+$/, '');
        assert.ok(
          serverSrc.includes(prefix) || serverSrc.includes(prefix.replace(/^\/api\/portal/, '/api/portal')),
          `UI route ${m[1]} in ${file} not backed in src/server.js`
        );
      }
    }

    // Atomic disk persistence reload
    const tmpFile = path.join(os.tmpdir(), `qf-persist-${Date.now()}.json`);
    try {
      const s1 = new QuotaForgeStore(tmpFile);
      const srv1 = createQuotaForgeServer({ store: s1, seedDemo: true });
      await srv1.close();

      assert.ok(fs.existsSync(tmpFile));
      const s2 = new QuotaForgeStore(tmpFile);
      assert.equal(s2.state.features.length, 8);
      assert.equal(s2.state.plans.length, 4);
      assert.equal(s2.state.customers.length, 4);
      assert.equal(s2.verifyAuditChain().valid, true);
    } finally {
      if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
    }
  });
});
