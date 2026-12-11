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

const { createServer, CSP_HEADER } = require('../src/server');
const {
  DataForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  requireHealthyDataset,
  dataForgeWebhookMiddleware,
} = require('../sdk');

const ROOT_DIR = path.join(__dirname, '..');
const CLI_PATH = path.join(ROOT_DIR, 'bin', 'dataforge.js');

async function rawFetch(baseUrl, endpoint, opts = {}) {
  const res = await fetch(`${baseUrl}${endpoint}`, opts);
  const buf = Buffer.from(await res.arrayBuffer());
  const text = buf.toString('utf8');
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    // non-json response
  }
  return { status: res.status, headers: res.headers, buf, text, json };
}

test('DataForge Commercial Data Observability & Contract Suite (36 Tests)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dataforge-test-'));
  const dataFile = path.join(tmpDir, 'dataforge-state.json');

  const instance = createServer({
    dataFile,
    seed: true,
    allowLocalhostWebhooks: true,
  });
  const started = await instance.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${started.port}`;
  const adminKey = started.bootstrapKeys.adminApiKey;
  const observerKey = started.bootstrapKeys.observerApiKey;

  const adminClient = new DataForgeClient({ baseUrl, apiKey: adminKey });
  const observerClient = new DataForgeClient({ baseUrl, apiKey: observerKey });

  // Local webhook sink for Test #28
  const webhookSinkRecords = [];
  const sinkServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      webhookSinkRecords.push({
        headers: req.headers,
        rawBody,
        json: JSON.parse(rawBody || '{}'),
      });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ received: true }));
    });
  });
  await new Promise((resolve) => sinkServer.listen(0, '127.0.0.1', resolve));
  const sinkPort = sinkServer.address().port;

  t.after(async () => {
    await instance.stop();
    await new Promise((resolve) => {
      sinkServer.closeAllConnections?.();
      sinkServer.close(() => resolve());
    });
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  let createdEngKey = '';
  let createdGovKey = '';
  let createdRuntimeKey = '';
  let seededQualityCert = null;
  let storedArtifactId = '';

  await t.test('1. Health endpoint, public summary, public widget, and Ed25519 JWKS discovery work without auth', async () => {
    const h = await rawFetch(baseUrl, '/health');
    assert.equal(h.status, 200);
    assert.equal(h.json.ok, true);
    assert.equal(h.json.service, 'dataforge');

    const pub = await rawFetch(baseUrl, '/api/public/summary');
    assert.equal(pub.status, 200);
    assert.equal(pub.json.totalContracts, 5);
    assert.equal(pub.json.internalNotes, undefined);

    const jwks = await rawFetch(baseUrl, '/.well-known/jwks.json');
    assert.equal(jwks.status, 200);
    assert.equal(jwks.json.keys.length, 1);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');

    const widget = await rawFetch(baseUrl, '/widget.js');
    assert.equal(widget.status, 200);
    assert.match(widget.text, /attachShadow/);
  });

  await t.test('2. Seeded demo workspace populates 5 contracts, 6 lineage edges, quality runs, and valid DFPS1 cert', async () => {
    const sum = await adminClient.getSummary();
    assert.equal(sum.summary.totalContracts, 5);
    assert.equal(sum.summary.totalLineageEdges, 6);
    assert.equal(sum.summary.healthyCount, 5);
    assert.equal(sum.auditChain.valid, true);

    const certsRes = await rawFetch(baseUrl, '/api/certificates', {
      headers: { 'x-api-key': adminKey },
    });
    assert.equal(certsRes.status, 200);
    const postureCert = certsRes.json.certificates.find((c) => c.certType === 'DFPS1');
    assert.ok(postureCert);
    const jwks = await adminClient.getJwks();
    assert.equal(verifyCertificateOffline(postureCert, jwks).valid, true);
  });

  await t.test('3. Zero-eval ODCS Contract Linter validates clean contracts and blocks unsafe eval/ReDoS/tier0 unmasked PII (409)', async () => {
    const badRes = await rawFetch(baseUrl, '/api/contracts', {
      method: 'POST',
      headers: { 'x-api-key': adminKey, 'content-type': 'application/json' },
      body: JSON.stringify({
        datasetKey: 'bad_contract',
        name: 'Bad eval(1) Contract',
        domain: 'revenue',
        tier: 'tier0',
        ownerEmail: 'eng@acme.io',
        columns: [
          { name: 'ssn', type: 'string', nullable: false, pii: 'pii_ssn', masked: false },
          { name: 'ssn', type: 'string', nullable: false, pii: 'none', masked: false },
        ],
        rules: [
          { id: 'r1', type: 'pattern', column: 'unknown_col', regex: '(a+)+$' },
        ],
      }),
    });
    assert.equal(badRes.status, 409);
    assert.equal(badRes.json.error, 'CONTRACT_LINT_BLOCKED');
    const codes = badRes.json.details.errors.map((e) => e.code);
    assert.ok(codes.includes('UNSAFE_EXPRESSION'));
    assert.ok(codes.includes('TIER0_UNMASKED_PII_COLUMN'));
    assert.ok(codes.includes('DUPLICATE_COLUMN'));
    assert.ok(codes.includes('UNKNOWN_RULE_COLUMN'));
    assert.ok(codes.includes('UNSAFE_REGEX_PATTERN'));
  });

  await t.test('4. Contract creation computes canonical contractVersionSha256, PATCH bumps version & archives history, ODCS YAML exports cleanly', async () => {
    const created = await adminClient.createContract({
      datasetKey: 'invoices_ledger',
      name: 'Invoices Ledger',
      domain: 'revenue',
      tier: 'tier1',
      ownerEmail: 'billing-data@acme.io',
      freshnessSlaMinutes: 90,
      columns: [
        { name: 'invoice_id', type: 'uuid', nullable: false, primaryKey: true },
        { name: 'total_cents', type: 'integer', nullable: false },
      ],
      rules: [{ id: 'inv_unique', type: 'unique', column: 'invoice_id', severity: 'critical' }],
    });
    assert.equal(created.contract.version, 1);
    assert.equal(created.contract.contractVersionSha256.length, 64);

    const updated = await adminClient.updateContract('invoices_ledger', {
      columns: [
        { name: 'invoice_id', type: 'uuid', nullable: false, primaryKey: true },
        { name: 'total_cents', type: 'decimal', nullable: false },
        { name: 'currency', type: 'string', nullable: true },
      ],
    });
    assert.equal(updated.contract.version, 2);
    assert.equal(updated.contract.history.length, 1);
    assert.notEqual(updated.contract.contractVersionSha256, created.contract.contractVersionSha256);
    assert.equal(updated.schemaDiff.breaking, false);
    assert.ok(updated.schemaDiff.changes.some((c) => c.kind === 'TYPE_WIDENED'));
    assert.ok(updated.schemaDiff.changes.some((c) => c.kind === 'COLUMN_ADDED'));

    const yaml = await adminClient.exportOdcsYaml('invoices_ledger');
    assert.match(yaml, /apiVersion: v3\.0\.1/);
    assert.match(yaml, /datasetKey: invoices_ledger/);
    assert.match(yaml, /contractVersionSha256:/);
  });

  await t.test('5. Breaking Schema Differ catches COLUMN_DROPPED, TYPE_INCOMPATIBLE, NULLABILITY_WIDENED, PRIMARY_KEY_REMOVED & PII_UNMASKED', async () => {
    const diffRes = await adminClient.diffSchema('orders_fact', [
      { name: 'order_id', type: 'uuid', nullable: false, primaryKey: false },
      { name: 'customer_id', type: 'string', nullable: true },
      { name: 'customer_email', type: 'string', nullable: false, pii: 'pii_email', masked: false },
      { name: 'amount_cents', type: 'string', nullable: false },
      { name: 'settled_at', type: 'timestamp', nullable: false },
    ]);
    assert.equal(diffRes.diff.breaking, true);
    const kinds = diffRes.diff.changes.map((c) => c.kind);
    assert.ok(kinds.includes('COLUMN_DROPPED')); // region dropped
    assert.ok(kinds.includes('TYPE_INCOMPATIBLE')); // amount_cents integer->string
    assert.ok(kinds.includes('NULLABILITY_WIDENED')); // customer_id
    assert.ok(kinds.includes('PRIMARY_KEY_REMOVED')); // order_id
    assert.ok(kinds.includes('PII_UNMASKED')); // customer_email
  });

  await t.test('6. Lineage DAG blocks cyclic edges (409 LINEAGE_CYCLE_DETECTED) and computes multi-hop table & column blast radius', async () => {
    // Attempt cycle: churn_features_v2 -> orders_fact (orders_fact -> subscriptions_mrr -> churn_features_v2)
    const cycleRes = await rawFetch(baseUrl, '/api/lineage', {
      method: 'POST',
      headers: { 'x-api-key': adminKey, 'content-type': 'application/json' },
      body: JSON.stringify({
        upstreamDatasetKey: 'churn_features_v2',
        downstreamDatasetKey: 'orders_fact',
        downstreamType: 'dataset',
      }),
    });
    assert.equal(cycleRes.status, 409);
    assert.equal(cycleRes.json.error, 'LINEAGE_CYCLE_DETECTED');

    const fullBlast = await adminClient.getBlastRadius('orders_fact');
    assert.equal(fullBlast.blastRadius.affectedCount, 5);
    assert.equal(fullBlast.blastRadius.customerApisAffected, 1);
    assert.equal(fullBlast.blastRadius.mlModelsAffected, 1);
    assert.equal(fullBlast.blastRadius.dashboardsAffected, 1);
    assert.ok(fullBlast.blastRadius.totalCustomerImpactArrCents > 900000000);

    // Column-level lineage trace for amount_cents -> mrr_cents -> mrr_delta_30d -> f_mrr_velocity
    const colBlast = await adminClient.getBlastRadius('orders_fact', 'amount_cents');
    assert.ok(colBlast.blastRadius.affectedNodes.some((n) => n.datasetKey === 'renewal_risk_model'));
    assert.ok(colBlast.blastRadius.affectedNodes.some((n) => n.datasetKey === 'enterprise_billing_api'));
  });

  await t.test('7. Clean quality run seals offline-verifiable DFQT1 cert and deduplicates idempotencyKey', async () => {
    const first = await adminClient.ingestQualityRun({
      datasetKey: 'orders_fact',
      idempotencyKey: 'run-idem-001',
      freshnessLagMinutes: 10,
      rowCount: 100250,
      observedDistribution: { US: 0.55, EU: 0.30, APAC: 0.15 },
      columnMetrics: {
        order_id: { nullRate: 0, duplicateCount: 0 },
        amount_cents: { min: 100, max: 2000000 },
        region: { invalidValuesCount: 0 },
        customer_email: { piiViolationsCount: 0 },
      },
    });
    assert.equal(first.deduplicated, false);
    assert.equal(first.run.status, 'PASS');
    assert.equal(first.run.healthScore, 100);
    assert.equal(first.run.certificate.certType, 'DFQT1');
    seededQualityCert = first.run.certificate;

    const jwks = await adminClient.getJwks();
    assert.equal(verifyCertificateOffline(seededQualityCert, jwks).valid, true);

    const dup = await adminClient.ingestQualityRun({
      datasetKey: 'orders_fact',
      idempotencyKey: 'run-idem-001',
      freshnessLagMinutes: 999,
      rowCount: 1,
    });
    assert.equal(dup.deduplicated, true);
    assert.equal(dup.run.id, first.run.id);
  });

  await t.test('8. Volume Z-Score anomaly & row-count bounds failure trigger FAIL status and open blast-radius incident', async () => {
    const res = await adminClient.ingestQualityRun({
      datasetKey: 'orders_fact',
      freshnessLagMinutes: 12,
      rowCount: 1200, // far below minRows 5000 AND huge negative Z-score vs ~100,200 baseline
      observedDistribution: { US: 0.55, EU: 0.30, APAC: 0.15 },
    });
    assert.equal(res.run.status, 'FAIL');
    const volCheck = res.run.checkResults.find((c) => c.checkId === 'volume_anomaly');
    assert.equal(volCheck.status, 'FAIL');
    assert.ok(Math.abs(res.run.zScore) > 3);
    assert.equal(res.openedIncidents.length, 1);
    assert.ok(res.openedIncidents[0].blastRadiusSnapshot.totalCustomerImpactArrCents > 900000000);
  });

  await t.test('9. Population Stability Index (PSI) detects MODERATE_DRIFT (WARN) and SEVERE_DRIFT (FAIL)', async () => {
    const severe = await adminClient.ingestQualityRun({
      datasetKey: 'churn_features_v2',
      freshnessLagMinutes: 20,
      rowCount: 18500,
      observedDistribution: { low_risk: 0.25, med_risk: 0.35, high_risk: 0.40 },
    });
    assert.equal(severe.run.psiClassification, 'SEVERE_DRIFT');
    assert.ok(severe.run.psiScore >= 0.25);
    assert.equal(severe.run.status, 'FAIL');

    const moderate = await adminClient.ingestQualityRun({
      datasetKey: 'churn_features_v2',
      freshnessLagMinutes: 20,
      rowCount: 18500,
      observedDistribution: { low_risk: 0.56, med_risk: 0.24, high_risk: 0.20 },
    });
    assert.equal(moderate.run.psiClassification, 'MODERATE_DRIFT');
    assert.equal(moderate.run.status, 'WARN');
  });

  await t.test('10. Unmasked PII detection fails no_unmasked_pii rule and automatically scrubs secrets from notes/metadata', async () => {
    const res = await adminClient.ingestQualityRun({
      datasetKey: 'orders_fact',
      freshnessLagMinutes: 10,
      rowCount: 100200,
      columnMetrics: {
        customer_email: { sampleValues: ['alice@enterprise.com', '123-45-6789'] },
      },
      notes: 'Debug with sk_live_' + '1234567890abcdef123456 and postgres://admin:supersecret@db.internal:5432/prod',
    });
    assert.equal(res.run.status, 'FAIL');
    const piiCheck = res.run.checkResults.find((c) => c.checkId === 'email_masked_guard');
    assert.equal(piiCheck.status, 'FAIL');
    assert.ok(piiCheck.observed.detectedTypes.includes('EMAIL'));
    assert.ok(piiCheck.observed.detectedTypes.includes('SSN'));
    assert.ok(res.run.redactedSecretCount >= 2);
    assert.doesNotMatch(res.run.notes, /sk_live_/);
    assert.doesNotMatch(res.run.notes, /supersecret/);
  });

  await t.test('11. CI/CD Data Gate blocks failing dataset (409) and transitive downstream dependent dataset (includeUpstream=true)', async () => {
    const gateRoot = await adminClient.evaluateDataGate({ datasetKey: 'orders_fact' });
    assert.equal(gateRoot.decision, 'BLOCK');
    assert.equal(gateRoot.status, 409);

    // Downstream subscriptions_mrr should also be blocked when includeUpstream=true because orders_fact is FAIL
    const gateDown = await adminClient.evaluateDataGate({ datasetKey: 'subscriptions_mrr', includeUpstream: true });
    assert.equal(gateDown.decision, 'BLOCK');
    assert.ok(gateDown.reasons.some((r) => r.includes('Upstream dependency failure: orders_fact')));
  });

  await t.test('12. Resolving incidents and ingesting clean run restores orders_fact & downstream subscriptions_mrr Gate to ALLOW', async () => {
    const incList = await adminClient.listIncidents('open');
    for (const inc of incList.incidents) {
      await adminClient.resolveIncident(inc.id, 'Backfill completed & PII masked');
    }
    await adminClient.ingestQualityRun({
      datasetKey: 'orders_fact',
      freshnessLagMinutes: 5,
      rowCount: 100300,
      observedDistribution: { US: 0.55, EU: 0.30, APAC: 0.15 },
      columnMetrics: {
        order_id: { nullRate: 0, duplicateCount: 0 },
        amount_cents: { min: 100, max: 1000000 },
        region: { invalidValuesCount: 0 },
        customer_email: { piiViolationsCount: 0 },
      },
    });
    const gateRoot = await adminClient.evaluateDataGate({ datasetKey: 'orders_fact' });
    assert.equal(gateRoot.decision, 'ALLOW');
    assert.equal(gateRoot.status, 200);

    const gateDown = await adminClient.evaluateDataGate({ datasetKey: 'subscriptions_mrr', includeUpstream: true });
    assert.equal(gateDown.decision, 'ALLOW');
  });

  await t.test('13. Dual-Control SoD Waiver blocks self-approval (409 SELF_APPROVAL_FORBIDDEN) and independent governance approval seals DFWA1', async () => {
    const engRes = await adminClient.createApiKey({ name: 'Senior Data Eng', role: 'data_engineer' });
    const govRes = await adminClient.createApiKey({ name: 'Lead Data Governance', role: 'data_governance' });
    const rtRes = await adminClient.createApiKey({ name: 'Airflow Runtime', role: 'pipeline_runtime' });
    createdEngKey = engRes.apiKey;
    createdGovKey = govRes.apiKey;
    createdRuntimeKey = rtRes.apiKey;

    const engClient = new DataForgeClient({ baseUrl, apiKey: createdEngKey });
    const govClient = new DataForgeClient({ baseUrl, apiKey: createdGovKey });

    // Admin requests waiver then tries self-approve -> 409 SELF_APPROVAL_FORBIDDEN
    const adminWaiver = await adminClient.requestWaiver({
      datasetKey: 'orders_fact',
      waiverType: 'schema_breaking',
      ticketRef: 'CAB-701',
      durationHours: 24,
      reason: 'Planned column type migration across billing tables',
    });
    const selfRes = await rawFetch(baseUrl, `/api/waivers/${adminWaiver.waiver.id}/approve`, {
      method: 'POST',
      headers: { 'x-api-key': adminKey, 'content-type': 'application/json' },
      body: JSON.stringify({ note: 'self approve attempt' }),
    });
    assert.equal(selfRes.status, 409);
    assert.equal(selfRes.json.error, 'SELF_APPROVAL_FORBIDDEN');

    // Independent governance approves waiver -> seals DFWA1
    const approved = await govClient.approveWaiver(adminWaiver.waiver.id, 'Approved with backfill SLA');
    assert.equal(approved.waiver.status, 'approved');
    assert.equal(approved.waiver.certificate.certType, 'DFWA1');
    const jwks = await adminClient.getJwks();
    assert.equal(verifyCertificateOffline(approved.waiver.certificate, jwks).valid, true);

    // Inline breaking schema run on orders_fact is now WAIVED instead of FAIL
    const runWaived = await engClient.ingestQualityRun({
      datasetKey: 'orders_fact',
      freshnessLagMinutes: 5,
      rowCount: 100300,
      observedSchema: [
        { name: 'order_id', type: 'uuid', nullable: false, primaryKey: true },
        { name: 'customer_id', type: 'string', nullable: false },
        { name: 'customer_email', type: 'string', nullable: false, pii: 'pii_email', masked: true },
        { name: 'amount_cents', type: 'integer', nullable: false, pii: 'pii_financial', masked: true },
        { name: 'settled_at', type: 'timestamp', nullable: false },
        // region dropped -> covered by active DFWA1 schema_breaking waiver
      ],
    });
    assert.equal(runWaived.run.status, 'WAIVED');

    // Revoke waiver immediately -> next breaking run fails again
    await govClient.revokeWaiver(adminWaiver.waiver.id, 'Migration finished early');
  });

  await t.test('14. Waiver rejection & expired waiver auto-reversion during Radar Sweep', async () => {
    const govClient = new DataForgeClient({ baseUrl, apiKey: createdGovKey });
    const engClient = new DataForgeClient({ baseUrl, apiKey: createdEngKey });

    const wReject = await engClient.requestWaiver({
      datasetKey: 'user_events_clean',
      waiverType: 'freshness_sla',
      ticketRef: 'DATA-808',
      durationHours: 12,
      reason: 'Temporary ingestion lag during cluster resize',
    });
    const rejRes = await rawFetch(baseUrl, `/api/waivers/${wReject.waiver.id}/reject`, {
      method: 'POST',
      headers: { 'x-api-key': createdGovKey, 'content-type': 'application/json' },
      body: JSON.stringify({ reason: 'Insufficient mitigation plan' }),
    });
    assert.equal(rejRes.status, 200);
    assert.equal(rejRes.json.waiver.status, 'rejected');

    const wExpire = await engClient.requestWaiver({
      datasetKey: 'user_events_clean',
      waiverType: 'freshness_sla',
      ticketRef: 'DATA-809',
      expiresAt: new Date(Date.now() + 3600 * 1000).toISOString(),
      reason: 'Short 1h maintenance window waiver',
    });
    await govClient.approveWaiver(wExpire.waiver.id, 'Approved for 1h');

    // Sweep simulated 2 hours in the future -> auto-expires waiver
    const sweep = await adminClient.runRadarSweep({
      now: new Date(Date.now() + 2 * 3600 * 1000).toISOString(),
    });
    assert.ok(sweep.expiredWaiverIds.includes(wExpire.waiver.id));
  });

  await t.test('15. Reliability Radar Sweep deduplicates cooldown alerts and seals verifiable DFSL1 Monthly SLA & DFPS1 Posture certs', async () => {
    const futureIso = new Date(Date.now() + 5 * 3600 * 1000).toISOString();
    const firstSweep = await adminClient.runRadarSweep({ now: futureIso });
    assert.ok(firstSweep.newAlertsCount >= 1);

    const secondSweep = await adminClient.runRadarSweep({ now: futureIso });
    assert.equal(secondSweep.newAlertsCount, 0);
    assert.ok(secondSweep.deduplicatedCount >= 1);

    const slaRes = await adminClient.certifyMonthlySla({ period: '2026-12', datasetKey: 'orders_fact' });
    assert.equal(slaRes.certificate.certType, 'DFSL1');
    const postureRes = await adminClient.certifyPosture();
    assert.equal(postureRes.certificate.certType, 'DFPS1');

    const jwks = await adminClient.getJwks();
    assert.equal(verifyCertificateOffline(slaRes.certificate, jwks).valid, true);
    assert.equal(verifyCertificateOffline(postureRes.certificate, jwks).valid, true);
  });

  await t.test('16. Global Workspace Freeze (423) and Dataset Freeze (423) block Data Gate until unfrozen', async () => {
    await rawFetch(baseUrl, '/api/workspace/freeze', {
      method: 'POST',
      headers: { 'x-api-key': adminKey, 'content-type': 'application/json' },
      body: JSON.stringify({ frozen: true, reason: 'Warehouse incident SEV1' }),
    });
    const g1 = await adminClient.evaluateDataGate({ datasetKey: 'orders_fact' });
    assert.equal(g1.decision, 'BLOCK');
    assert.equal(g1.status, 423);
    assert.equal(g1.code, 'WORKSPACE_FROZEN');

    await rawFetch(baseUrl, '/api/workspace/freeze', {
      method: 'POST',
      headers: { 'x-api-key': adminKey, 'content-type': 'application/json' },
      body: JSON.stringify({ frozen: false }),
    });

    await rawFetch(baseUrl, '/api/contracts/orders_fact/freeze', {
      method: 'POST',
      headers: { 'x-api-key': adminKey, 'content-type': 'application/json' },
      body: JSON.stringify({ frozen: true, reason: 'Quarantined table' }),
    });
    const g2 = await adminClient.evaluateDataGate({ datasetKey: 'orders_fact' });
    assert.equal(g2.decision, 'BLOCK');
    assert.equal(g2.status, 423);
    assert.equal(g2.code, 'DATASET_FROZEN');

    await rawFetch(baseUrl, '/api/contracts/orders_fact/freeze', {
      method: 'POST',
      headers: { 'x-api-key': adminKey, 'content-type': 'application/json' },
      body: JSON.stringify({ frozen: false }),
    });
  });

  await t.test('17. StrictWarn Gate blocks WARN dataset while standard Gate allows WARN', async () => {
    const gNormal = await adminClient.evaluateDataGate({ datasetKey: 'churn_features_v2', strictWarn: false });
    assert.equal(gNormal.decision, 'ALLOW');

    const gStrict = await adminClient.evaluateDataGate({ datasetKey: 'churn_features_v2', strictWarn: true });
    assert.equal(gStrict.decision, 'BLOCK');
    assert.equal(gStrict.status, 409);
  });

  await t.test('18. AES-256-GCM AAD-Bound Quarantine Vault encrypts, scrubs secrets, decrypts, and detects tampering (422)', async () => {
    const stored = await adminClient.storeVaultArtifact({
      datasetKey: 'orders_fact',
      title: 'Quarantined Batch #99',
      classification: 'quarantine_sample',
      content: 'row=44 key=AKIAIOSFODNN7EXAMPLE ssn=123-45-6789',
    });
    storedArtifactId = stored.artifact.id;
    assert.ok(stored.artifact.redactedSecretCount >= 2);

    const dec = await adminClient.decryptVaultArtifact(storedArtifactId);
    assert.match(dec.artifact.content, /\[REDACTED_AWS_KEY\]/);
    assert.match(dec.artifact.content, /\[REDACTED_SSN\]/);
    assert.doesNotMatch(dec.artifact.content, /AKIAIOSFODNN7EXAMPLE/);

    // Tamper ciphertext in store -> must fail with 422 VAULT_TAMPER_DETECTED
    const target = instance.store.state.vault.artifacts.find((a) => a.id === storedArtifactId);
    const origCt = target.envelope.ciphertextBase64;
    const tamperedBytes = Buffer.from(origCt, 'base64');
    tamperedBytes[0] ^= 0xff;
    target.envelope.ciphertextBase64 = tamperedBytes.toString('base64');

    const failDec = await rawFetch(baseUrl, `/api/vault/artifacts/${storedArtifactId}/decrypt`, {
      method: 'POST',
      headers: { 'x-api-key': adminKey, 'content-type': 'application/json' },
      body: '{}',
    });
    assert.equal(failDec.status, 422);
    assert.equal(failDec.json.error, 'VAULT_TAMPER_DETECTED');

    // Restore ciphertext for subsequent KEK rotation test
    target.envelope.ciphertextBase64 = origCt;
  });

  await t.test('19. Zero-downtime Vault KEK rotation re-wraps all stored artifacts and preserves clean decryption', async () => {
    const prevKek = instance.store.state.vault.activeKekId;
    const rot = await adminClient.rotateVaultKek();
    assert.notEqual(rot.activeKekId, prevKek);
    assert.ok(rot.rewrappedCount >= 2);

    const dec = await adminClient.decryptVaultArtifact(storedArtifactId);
    assert.match(dec.artifact.content, /row=44/);
    assert.equal(dec.artifact.kekId, rot.activeKekId);
  });

  await t.test('20. Zero-Leakage Consumer Data SLA Portal rejects bad PIN (401) and strictly isolates internal notes & warehouse hints', async () => {
    const badAuth = await rawFetch(baseUrl, '/api/portal/acme-analytics-sla/auth', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ pin: '0000' }),
    });
    assert.equal(badAuth.status, 401);
    assert.equal(badAuth.json.error, 'INVALID_PORTAL_PIN');

    const okAuth = await rawFetch(baseUrl, '/api/portal/acme-analytics-sla/auth', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ pin: '5619' }),
    });
    assert.equal(okAuth.status, 200);
    assert.match(okAuth.json.token, /^DFCP1\./);

    const dataRes = await rawFetch(baseUrl, '/api/portal/acme-analytics-sla/data', {
      headers: { authorization: `Bearer ${okAuth.json.token}` },
    });
    assert.equal(dataRes.status, 200);
    // Scoped to domains ['revenue', 'ml'] -> must NOT leak product or growth datasets
    const keys = dataRes.json.datasets.map((d) => d.datasetKey);
    assert.ok(keys.includes('orders_fact'));
    assert.ok(keys.includes('churn_features_v2'));
    assert.ok(!keys.includes('user_events_clean'));
    assert.ok(!keys.includes('marketing_spend_daily'));
    // Zero leakage of internal notes / warehouse hints
    assert.doesNotMatch(dataRes.text, /INTERNAL_ONLY/);
    assert.doesNotMatch(dataRes.text, /svc_rev@/);
  });

  await t.test('21. Consumer Portal seals verifiable DFSL1 cert and instant JTI revocation blocks access (401 TOKEN_REVOKED)', async () => {
    const createRes = await rawFetch(baseUrl, '/api/portals', {
      method: 'POST',
      headers: { 'x-api-key': adminKey, 'content-type': 'application/json' },
      body: JSON.stringify({
        slug: 'partner-bi-sla',
        consumerName: 'Partner BI Platform',
        allowedDomains: ['revenue'],
        pin: '7721',
      }),
    });
    assert.equal(createRes.status, 201);

    const authRes = await rawFetch(baseUrl, '/api/portal/partner-bi-sla/auth', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ pin: '7721' }),
    });
    const token = authRes.json.token;

    const certRes = await rawFetch(baseUrl, '/api/portal/partner-bi-sla/certify-sla', {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ period: '2026-12' }),
    });
    assert.equal(certRes.status, 201);
    const jwks = await adminClient.getJwks();
    assert.equal(verifyCertificateOffline(certRes.json.certificate, jwks).valid, true);

    const revRes = await rawFetch(baseUrl, '/api/portals/partner-bi-sla/revoke', {
      method: 'POST',
      headers: { 'x-api-key': adminKey, 'content-type': 'application/json' },
      body: '{}',
    });
    assert.equal(revRes.status, 200);

    const blocked = await rawFetch(baseUrl, '/api/portal/partner-bi-sla/data', {
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(blocked.status, 401);
    assert.equal(blocked.json.error, 'TOKEN_REVOKED');
  });

  await t.test('22. 6-role RBAC enforcement isolates observer, pipeline_runtime, data_engineer, and data_governance privileges', async () => {
    // Observer gets masked internalNotes and cannot write contracts
    const obsContracts = await observerClient.listContracts();
    const obsOrders = obsContracts.contracts.find((c) => c.datasetKey === 'orders_fact');
    assert.equal(obsOrders.internalNotes, '[REDACTED_FOR_OBSERVER]');
    assert.equal(obsOrders.warehouseConnectionHint, '[REDACTED_FOR_OBSERVER]');

    const obsWrite = await rawFetch(baseUrl, '/api/contracts', {
      method: 'POST',
      headers: { 'x-api-key': observerKey, 'content-type': 'application/json' },
      body: JSON.stringify({ datasetKey: 'x', name: 'x', domain: 'ml', ownerEmail: 'a@b.io', columns: [{ name: 'id', type: 'uuid' }] }),
    });
    assert.equal(obsWrite.status, 403);

    // pipeline_runtime cannot approve waivers or rotate KEK
    const rtApprove = await rawFetch(baseUrl, '/api/vault/rotate-kek', {
      method: 'POST',
      headers: { 'x-api-key': createdRuntimeKey, 'content-type': 'application/json' },
      body: '{}',
    });
    assert.equal(rtApprove.status, 403);

    // data_engineer cannot approve waivers (only admin / data_governance)
    const engApprove = await rawFetch(baseUrl, '/api/waivers/wav_missing/approve', {
      method: 'POST',
      headers: { 'x-api-key': createdEngKey, 'content-type': 'application/json' },
      body: '{}',
    });
    assert.equal(engApprove.status, 403);
  });

  await t.test('23. Domain-scoped and dataset-scoped API keys enforce strict multi-domain boundaries (403 KEY_SCOPE_FORBIDDEN)', async () => {
    const mlOnly = await adminClient.createApiKey({
      name: 'ML Domain Only Key',
      role: 'pipeline_runtime',
      allowedDomains: ['ml'],
    });
    const resList = await rawFetch(baseUrl, '/api/contracts', {
      headers: { 'x-api-key': mlOnly.apiKey },
    });
    assert.equal(resList.status, 200);
    assert.ok(resList.json.contracts.every((c) => c.domain === 'ml'));

    const forbiddenGet = await rawFetch(baseUrl, '/api/contracts/orders_fact', {
      headers: { 'x-api-key': mlOnly.apiKey },
    });
    assert.equal(forbiddenGet.status, 403);
    assert.equal(forbiddenGet.json.error, 'KEY_SCOPE_FORBIDDEN');
  });

  await t.test('24. Dual-key zero-downtime Ed25519 JWKS rotation keeps old DFQT1 certs valid and detects tampered payloads', async () => {
    const rotRes = await rawFetch(baseUrl, '/api/keys/rotate-signing', {
      method: 'POST',
      headers: { 'x-api-key': adminKey, 'content-type': 'application/json' },
      body: '{}',
    });
    assert.equal(rotRes.status, 200);
    assert.equal(rotRes.json.jwks.keys.length, 2);

    const jwks = await adminClient.getJwks();
    // Old cert signed with previous kid still verifies cleanly
    assert.equal(verifyCertificateOffline(seededQualityCert, jwks).valid, true);

    // New cert uses new kid
    const newPosture = await adminClient.certifyPosture();
    assert.equal(newPosture.certificate.kid, rotRes.json.activeKid);
    assert.equal(verifyCertificateOffline(newPosture.certificate, jwks).valid, true);

    // Tampered cert fails verification
    const tampered = JSON.parse(JSON.stringify(newPosture.certificate));
    tampered.payload.avgHealthScore = 0;
    const verFail = verifyCertificateOffline(tampered, jwks);
    assert.equal(verFail.valid, false);
  });

  await t.test('25. Hardened SSRF guard blocks metadata, IPv4-mapped IPv6, decimal/hex/octal numeric IPs, private IPs, creds & file://', async () => {
    const strictInstance = createServer({ seed: true, allowLocalhostWebhooks: false });
    const strictStarted = await strictInstance.start(0, '127.0.0.1');
    const strictUrl = `http://127.0.0.1:${strictStarted.port}`;
    const strictKey = strictStarted.bootstrapKeys.adminApiKey;

    const payloads = [
      ['http://169.254.169.254/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
      ['http://[::ffff:169.254.169.254]/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
      ['http://[::ffff:127.0.0.1]/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://2130706433/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
      ['http://0x7f000001/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
      ['http://0177.0.0.1/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
      ['http://10.0.0.5/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://127.0.0.1/hook', 'SSRF_LOOPBACK_BLOCKED'],
      ['http://user:pass@hooks.example.com/df', 'SSRF_CREDENTIALS_BLOCKED'],
      ['file:///etc/passwd', 'SSRF_SCHEME_BLOCKED'],
    ];
    try {
      for (const [url, expectedCode] of payloads) {
        const res = await rawFetch(strictUrl, '/api/webhooks', {
          method: 'POST',
          headers: { 'x-api-key': strictKey, 'content-type': 'application/json' },
          body: JSON.stringify({ name: 'Evil', url }),
        });
        assert.equal(res.status, 400, `Expected 400 for ${url}`);
        assert.equal(res.json.error, expectedCode, `Expected ${expectedCode} for ${url}, got ${res.json.error}`);
      }
    } finally {
      await strictInstance.stop();
    }
  });

  await t.test('26. Real local webhook delivery, dual-secret HMAC rotation, middleware verification, and 1-click replay', async () => {
    const reg = await adminClient.registerWebhook({
      name: 'Local Sink',
      url: `http://127.0.0.1:${sinkPort}/df-hook`,
      events: ['quality.run.completed', 'quality.run.failed'],
    });
    const oldSecret = reg.webhook.secret;
    const rot = await adminClient.rotateWebhookSecret(reg.webhook.id);
    const newSecret = rot.webhook.secret;
    assert.notEqual(oldSecret, newSecret);

    await adminClient.ingestQualityRun({
      datasetKey: 'marketing_spend_daily',
      freshnessLagMinutes: 15,
      rowCount: 950,
    });
    assert.ok(webhookSinkRecords.length >= 1);
    const last = webhookSinkRecords[webhookSinkRecords.length - 1];
    const sigHeader = last.headers['x-dataforge-signature'];
    assert.equal(verifyWebhookSignature(last.rawBody, sigHeader, newSecret).valid, true);
    assert.equal(verifyWebhookSignature(last.rawBody, sigHeader, 'wrong', { previousSecret: oldSecret }).valid, true);

    // Express middleware test
    let mwCalled = false;
    const mw = dataForgeWebhookMiddleware({ secret: newSecret });
    mw(
      { rawBody: last.rawBody, headers: last.headers },
      { status: () => ({ json: () => {} }) },
      () => {
        mwCalled = true;
      }
    );
    assert.equal(mwCalled, true);

    // 1-click replay
    const delivRes = await rawFetch(baseUrl, '/api/webhooks/deliveries', {
      headers: { 'x-api-key': adminKey },
    });
    const origId = delivRes.json.deliveries[0].id;
    const beforeCount = webhookSinkRecords.length;
    const replayed = await adminClient.replayDelivery(origId);
    assert.equal(replayed.delivery.status, 'delivered');
    assert.equal(webhookSinkRecords.length, beforeCount + 1);
  });

  await t.test('27. Tamper-evident SHA-256 audit chain verifies intact state and catches entry tampering', async () => {
    const cleanAudit = await rawFetch(baseUrl, '/api/audit', {
      headers: { 'x-api-key': adminKey },
    });
    assert.equal(cleanAudit.status, 200);
    assert.equal(cleanAudit.json.integrity.valid, true);

    const origAction = instance.store.state.auditLog[0].action;
    instance.store.state.auditLog[0].action = 'tampered.action';
    const broken = instance.store.verifyAuditChain();
    assert.equal(broken.valid, false);
    assert.equal(broken.reason, 'ENTRY_HASH_TAMPERED');

    instance.store.state.auditLog[0].action = origAction;
    assert.equal(instance.store.verifyAuditChain().valid, true);
  });

  await t.test('28. Formula-safe CSV exports include raw wire-byte UTF-8 BOM (0xEF 0xBB 0xBF) and neutralize formula injection', async () => {
    await adminClient.createContract({
      datasetKey: 'formula_test_tbl',
      name: '=HYPERLINK("http://evil.example","Click")',
      domain: 'growth',
      tier: 'tier2',
      ownerEmail: 'csv@acme.io',
      columns: [{ name: 'id', type: 'uuid', nullable: false }],
    });
    const rawCsv = await rawFetch(baseUrl, '/api/exports/csv?kind=contracts', {
      headers: { 'x-api-key': adminKey },
    });
    assert.equal(rawCsv.status, 200);
    // Verify exact raw wire UTF-8 BOM bytes
    assert.deepEqual([...rawCsv.buf.slice(0, 3)], [0xef, 0xbb, 0xbf]);
    assert.match(rawCsv.text, /"'=HYPERLINK\(/);

    // SDK exportCsv preserves leading BOM character (\uFEFF)
    const sdkCsv = await adminClient.exportCsv('contracts');
    assert.equal(sdkCsv.charCodeAt(0), 0xfeff);
  });

  await t.test('29. Printable A4 Governance Pack HTML escapes XSS payloads and Prometheus /metrics exposes gauges', async () => {
    await adminClient.createContract({
      datasetKey: 'xss_test_tbl',
      name: '<script>alert("xss")</script>',
      domain: 'growth',
      tier: 'tier2',
      ownerEmail: 'xss@acme.io',
      columns: [{ name: 'id', type: 'uuid', nullable: false }],
    });
    const pack = await rawFetch(baseUrl, '/api/exports/governance-pack', {
      headers: { 'x-api-key': adminKey },
    });
    assert.equal(pack.status, 200);
    assert.doesNotMatch(pack.text, /<script>alert/);
    assert.match(pack.text, /&lt;script&gt;alert/);

    const metrics = await rawFetch(baseUrl, '/metrics');
    assert.equal(metrics.status, 200);
    assert.match(metrics.text, /dataforge_contracts_total \d+/);
    assert.match(metrics.text, /dataforge_workspace_health_score \d+/);
    assert.match(metrics.text, /dataforge_audit_chain_valid 1/);
  });

  await t.test('30. Live SSE stream delivers real-time quality.run event', async () => {
    const received = await new Promise((resolve, reject) => {
      const req = http.get(
        `${baseUrl}/api/stream?apiKey=${encodeURIComponent(adminKey)}`,
        (res) => {
          let buf = '';
          res.on('data', (chunk) => {
            buf += chunk.toString('utf8');
            if (buf.includes('event: connected') && !req._triggered) {
              req._triggered = true;
              adminClient
                .ingestQualityRun({
                  datasetKey: 'marketing_spend_daily',
                  freshnessLagMinutes: 10,
                  rowCount: 960,
                })
                .catch(reject);
            }
            if (buf.includes('event: quality.run')) {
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
      }, 4000);
    });
    assert.match(received, /event: quality\.run/);
    assert.match(received, /marketing_spend_daily/);
  });

  await t.test('31. Official SDK requireHealthyDataset Express middleware allows healthy dataset and blocks failing with 503/headers', async () => {
    const mwAllow = requireHealthyDataset({ client: adminClient, datasetKey: 'orders_fact' });
    const allowHeaders = {};
    let nextCalled = false;
    await mwAllow(
      {},
      { setHeader: (k, v) => { allowHeaders[k] = v; } },
      () => { nextCalled = true; }
    );
    assert.equal(nextCalled, true);
    assert.equal(allowHeaders['x-dataforge-decision'], 'ALLOW');

    const mwBlock = requireHealthyDataset({ client: adminClient, datasetKey: 'churn_features_v2', strictWarn: true });
    let blockStatus = 0;
    let blockBody = null;
    await mwBlock(
      {},
      {
        setHeader: () => {},
        status: (code) => {
          blockStatus = code;
          return { json: (body) => { blockBody = body; } };
        },
      },
      () => { assert.fail('Should not call next() when dataset gate blocks'); }
    );
    assert.equal(blockStatus, 503);
    assert.equal(blockBody.error, 'DATA_GATE_BLOCKED');
  });

  await t.test('32. Official Async CLI executes lint-contract, data-gate (exit 0/2), blast-radius, verify-cert, and status', async () => {
    const contractFile = path.join(tmpDir, 'clean.contract.json');
    fs.writeFileSync(
      contractFile,
      JSON.stringify({
        datasetKey: 'cli_test_tbl',
        name: 'CLI Table',
        domain: 'ml',
        tier: 'tier1',
        ownerEmail: 'cli@acme.io',
        columns: [{ name: 'id', type: 'uuid', nullable: false }],
      })
    );
    const lintOut = await execFileAsync(process.execPath, [CLI_PATH, 'lint-contract', contractFile]);
    assert.equal(JSON.parse(lintOut.stdout).ok, true);

    const statusOut = await execFileAsync(process.execPath, [CLI_PATH, 'status', '--server', baseUrl, '--api-key', adminKey]);
    assert.equal(JSON.parse(statusOut.stdout).summary.workspaceSlug, 'dataforge-prod');

    const gateAllow = await execFileAsync(process.execPath, [
      CLI_PATH, 'data-gate', '--dataset', 'orders_fact', '--server', baseUrl, '--api-key', adminKey,
    ]);
    assert.equal(JSON.parse(gateAllow.stdout).decision, 'ALLOW');

    let blockExitCode = 0;
    try {
      await execFileAsync(process.execPath, [
        CLI_PATH, 'data-gate', '--dataset', 'churn_features_v2', '--strict-warn', '--server', baseUrl, '--api-key', adminKey,
      ]);
    } catch (err) {
      blockExitCode = err.code;
    }
    assert.equal(blockExitCode, 2);

    const blastOut = await execFileAsync(process.execPath, [
      CLI_PATH, 'blast-radius', '--dataset', 'orders_fact', '--column', 'amount_cents', '--server', baseUrl, '--api-key', adminKey,
    ]);
    assert.ok(JSON.parse(blastOut.stdout).blastRadius.affectedCount >= 3);

    const certFile = path.join(tmpDir, 'dfqt1.json');
    fs.writeFileSync(certFile, JSON.stringify(seededQualityCert));
    const verOut = await execFileAsync(process.execPath, [
      CLI_PATH, 'verify-cert', certFile, '--jwks', `${baseUrl}/.well-known/jwks.json`,
    ]);
    assert.equal(JSON.parse(verOut.stdout).valid, true);
  });

  await t.test('33. Prototype-pollution defense strips __proto__/constructor/prototype across API ingestion', async () => {
    const res = await rawFetch(baseUrl, '/api/contracts/lint', {
      method: 'POST',
      headers: { 'x-api-key': adminKey, 'content-type': 'application/json' },
      body: '{"datasetKey":"proto_safe","name":"Safe","domain":"ml","ownerEmail":"a@b.io","columns":[{"name":"id","type":"uuid"}],"__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 200);
    assert.equal(({}).polluted, undefined);
  });

  await t.test('34. API key revocation immediately blocks subsequent requests with 401 INVALID_API_KEY', async () => {
    const tempKey = await adminClient.createApiKey({ name: 'Ephemeral CI Key', role: 'observer' });
    const okRes = await rawFetch(baseUrl, '/api/summary', { headers: { 'x-api-key': tempKey.apiKey } });
    assert.equal(okRes.status, 200);

    const delRes = await rawFetch(baseUrl, `/api/api-keys/${tempKey.record.id}`, {
      method: 'DELETE',
      headers: { 'x-api-key': adminKey },
    });
    assert.equal(delRes.status, 200);

    const revRes = await rawFetch(baseUrl, '/api/summary', { headers: { 'x-api-key': tempKey.apiKey } });
    assert.equal(revRes.status, 401);
    assert.equal(revRes.json.error, 'INVALID_API_KEY');
  });

  await t.test('35. Strict CSP header & Static UI hygiene (zero inline scripts, inline handlers, inline styles, or innerHTML)', async () => {
    const htmlRes = await rawFetch(baseUrl, '/');
    assert.equal(htmlRes.status, 200);
    assert.equal(htmlRes.headers.get('content-security-policy'), CSP_HEADER);
    assert.equal(htmlRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(htmlRes.headers.get('x-content-type-options'), 'nosniff');

    const staticFiles = ['index.html', 'portal.html', 'app.js', 'portal.js', 'widget.js'];
    for (const file of staticFiles) {
      const content = fs.readFileSync(path.join(ROOT_DIR, 'public', file), 'utf8');
      assert.doesNotMatch(content, /\son[a-z]+\s*=/i, `Inline event handler found in ${file}`);
      assert.doesNotMatch(content, /\sstyle\s*=/i, `Inline style found in ${file}`);
      if (file.endsWith('.js')) {
        assert.doesNotMatch(content, /\.innerHTML\s*=/i, `innerHTML assignment found in ${file}`);
      }
      if (file.endsWith('.html')) {
        assert.doesNotMatch(content, /<script(?![^>]*\bsrc=)/i, `Inline script block found in ${file}`);
      }
    }
  });

  await t.test('36. 100% UI-to-API route parity and atomic JSON disk persistence reload', async () => {
    const appJs = fs.readFileSync(path.join(ROOT_DIR, 'public', 'app.js'), 'utf8');
    const portalJs = fs.readFileSync(path.join(ROOT_DIR, 'public', 'portal.js'), 'utf8');
    const serverJs = fs.readFileSync(path.join(ROOT_DIR, 'src', 'server.js'), 'utf8');

    const staticEndpoints = [
      '/api/summary',
      '/api/contracts',
      '/api/contracts/lint',
      '/api/quality/runs',
      '/api/gate/evaluate',
      '/api/lineage',
      '/api/incidents',
      '/api/waivers',
      '/api/radar/sweep',
      '/api/radar/alerts',
      '/api/certificates/posture',
      '/api/certificates/sla',
      '/api/vault/artifacts',
      '/api/vault/rotate-kek',
      '/api/portals',
      '/api/webhooks',
      '/api/keys/rotate-signing',
      '/api/workspace/freeze',
      '/api/audit',
      '/api/stream',
    ];
    for (const ep of staticEndpoints) {
      assert.ok(appJs.includes(ep), `app.js missing expected endpoint ${ep}`);
      assert.ok(serverJs.includes(ep), `server.js missing expected endpoint ${ep}`);
    }
    assert.ok(portalJs.includes('/api/portal/'));

    // Atomic disk persistence reload
    assert.ok(fs.existsSync(dataFile));
    const reloaded = createServer({ dataFile, seed: false });
    assert.equal(reloaded.store.loadedFromDisk, true);
    assert.ok(reloaded.store.state.contracts.some((c) => c.datasetKey === 'invoices_ledger'));
    assert.equal(reloaded.store.verifyAuditChain().valid, true);
  });
});
