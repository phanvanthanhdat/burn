'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const { execFile } = require('child_process');
const { promisify } = require('util');

const execFileAsync = promisify(execFile);

const { createExportForgeServer } = require('../src/server');
const {
  ExportForgeClient,
  verifyCertificateOffline,
  requireExportComplianceGate,
  exportForgeWebhookMiddleware,
} = require('../sdk');

const ROOT = path.join(__dirname, '..');

function makeTempFile(name) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'exportforge-test-'));
  return { dir, file: path.join(dir, name) };
}

test('ExportForge Commercial Scheduled Data Export & White-Label Reporting Suite (36 Tests)', async (t) => {
  const tmp = makeTempFile('state.json');
  const instance = createExportForgeServer({
    filePath: tmp.file,
    seedDemo: true,
    allowLocalWebhooks: true,
  });
  const started = await instance.listen(0, '127.0.0.1');
  const { baseUrl, seedInfo } = started;
  const keys = seedInfo.demoKeys;

  const admin = new ExportForgeClient({ baseUrl, apiKey: keys.admin, actorId: 'admin-alice' });
  const steward = new ExportForgeClient({ baseUrl, apiKey: keys.data_steward, actorId: 'steward-bob' });
  const analyst = new ExportForgeClient({ baseUrl, apiKey: keys.analyst, actorId: 'analyst-carol' });
  const publisher = new ExportForgeClient({ baseUrl, apiKey: keys.publisher, actorId: 'publisher-dave' });
  const runtime = new ExportForgeClient({ baseUrl, apiKey: keys.app_runtime, actorId: 'runtime-svc' });
  const observer = new ExportForgeClient({ baseUrl, apiKey: keys.observer, actorId: 'observer-eve' });

  t.after(async () => {
    await instance.close();
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  });

  await t.test('1. Health endpoint, public summary, widget.js, and Ed25519 JWKS work without auth', async () => {
    const anon = new ExportForgeClient({ baseUrl });
    const h = await anon.health();
    assert.equal(h.status, 200);
    assert.equal(h.data.ok, true);

    const pub = await anon.publicSummary();
    assert.equal(pub.status, 200);
    assert.equal(pub.data.product, 'ExportForge');

    const jwks = await anon.getJwks();
    assert.equal(jwks.status, 200);
    assert.equal(Array.isArray(jwks.data.keys), true);
    assert.equal(jwks.data.keys.length, 1);

    const wid = await anon._request('GET', '/widget.js');
    assert.equal(wid.status, 200);
    assert.match(wid.raw, /attachShadow/);
  });

  await t.test('2. Seeded demo workspace populates 2 blueprints, 2 schedules, 2 runs with EXPR1 & valid EXPS1 cert', async () => {
    const sum = await admin.getSummary();
    assert.equal(sum.status, 200);
    assert.equal(sum.data.blueprintsCount, 2);
    assert.equal(sum.data.runsCount, 2);
    assert.equal(sum.data.activeSchedulesCount, 2);
    assert.equal(sum.data.auditChainValid, true);

    const jwks = (await admin.getJwks()).data;
    const postureCheck = verifyCertificateOffline(sum.data.latestPostureCert, jwks);
    assert.equal(postureCheck.valid, true);
    assert.equal(postureCheck.certType, 'EXPS1');

    const runs = (await admin.listRuns()).data.runs;
    assert.equal(runs.length, 2);
    for (const r of runs) {
      const vc = verifyCertificateOffline(r.certificate, jwks);
      assert.equal(vc.valid, true);
      assert.equal(vc.certType, 'EXPR1');
    }
  });

  await t.test('3. Zero-eval Blueprint Linter validates clean schemas and blocks eval/ReDoS/unmasked sensitive PII (409)', async () => {
    const clean = await analyst.lintBlueprint({
      name: 'Clean Export',
      datasetKey: 'orders',
      columns: [
        { key: 'orderId', label: 'Order ID', piiClass: 'none', maskStrategy: 'none' },
        { key: 'ssn', label: 'SSN', piiClass: 'ssn', maskStrategy: 'last4' },
      ],
    });
    assert.equal(clean.status, 200);
    assert.equal(clean.data.valid, true);

    const badEval = await analyst.lintBlueprint({
      name: 'eval(process.env)',
      datasetKey: 'orders',
      columns: [{ key: 'id', piiClass: 'none', maskStrategy: 'none' }],
    });
    assert.equal(badEval.status, 409);
    assert.equal(badEval.data.valid, false);

    const badRedos = await analyst.lintBlueprint({
      name: 'ReDoS Test',
      description: 'Pattern (a+)+ breaks',
      datasetKey: 'orders',
      columns: [{ key: 'id', piiClass: 'none', maskStrategy: 'none' }],
    });
    assert.equal(badRedos.status, 409);

    const badSsn = await analyst.lintBlueprint({
      name: 'Unmasked SSN Blueprint',
      datasetKey: 'payroll',
      columns: [{ key: 'ssn', label: 'SSN', piiClass: 'ssn', maskStrategy: 'none' }],
    });
    assert.equal(badSsn.status, 409);
    assert.ok(badSsn.data.errors.some((e) => e.code === 'UNMASKED_SENSITIVE_PII'));
  });

  await t.test('4. Blueprint creation computes canonical SHA-256 and PATCH bumps version & archives revisions', async () => {
    const created = await analyst.createBlueprint({
      id: 'bp-pii-matrix-test',
      name: 'PII Masking Matrix Blueprint',
      datasetKey: 'customer_records',
      allowedFormats: ['csv', 'json', 'ndjson', 'html'],
      maxRows: 3,
      columns: [
        { key: 'recId', label: 'ID', type: 'string', piiClass: 'none', maskStrategy: 'none' },
        { key: 'email', label: 'Email', type: 'string', piiClass: 'email', maskStrategy: 'partial_email' },
        { key: 'ssn', label: 'SSN', type: 'string', piiClass: 'ssn', maskStrategy: 'last4' },
        { key: 'phone', label: 'Phone', type: 'string', piiClass: 'phone', maskStrategy: 'redact' },
        { key: 'userKey', label: 'User Pseudo', type: 'string', piiClass: 'custom', maskStrategy: 'hash_sha256' },
        { key: 'salary', label: 'Salary Band', type: 'number', piiClass: 'custom', maskStrategy: 'generalize_bucket', bucketSize: 10000 },
        { key: 'secretCol', label: 'Drop Me', type: 'string', piiClass: 'custom', maskStrategy: 'drop' },
        { key: 'note', label: 'Notes', type: 'string', piiClass: 'none', maskStrategy: 'none' },
      ],
    });
    assert.equal(created.status, 201);
    const sha1 = created.data.blueprint.blueprintVersionSha256;
    assert.equal(sha1.length, 64);

    const patched = await analyst.updateBlueprint('bp-pii-matrix-test', {
      description: 'Updated description for v2',
    });
    assert.equal(patched.status, 200);
    assert.equal(patched.data.blueprint.version, 2);
    assert.notEqual(patched.data.blueprint.blueprintVersionSha256, sha1);
    assert.equal(patched.data.blueprint.revisions.length, 1);
  });

  await t.test('5. Strict multi-tenant isolation ensures acme-corp exports NEVER leak globex-inc rows', async () => {
    const runRes = await publisher.runExport({
      blueprintId: 'bp-tenant-billing-ledger',
      tenantId: 'acme-corp',
      format: 'json',
    });
    assert.equal(runRes.status, 201);
    const dl = await publisher.downloadByToken(runRes.data.downloadLink.token);
    assert.equal(dl.status, 200);
    const parsed = JSON.parse(dl.buffer.toString('utf8'));
    assert.equal(parsed.tenantId, 'acme-corp');
    assert.equal(parsed.rowCount, 2);
    assert.ok(parsed.rows.every((r) => r.invoiceId !== 'INV-2026-901'));
    assert.doesNotMatch(dl.buffer.toString('utf8'), /globex/i);
  });

  await t.test('6. Role-based PII masking applies all 6 strategies and scrubs accidental raw secrets', async () => {
    await publisher.ingestRows('customer_records', [
      {
        id: 'r1',
        tenantId: 'acme-corp',
        recId: 'R-001',
        email: 'alice.smith@acme.io',
        ssn: '123-45-6789',
        phone: '+1-415-555-0199',
        userKey: 'usr_998877',
        salary: 145000,
        secretCol: 'TOP_SECRET_DROP',
        note: 'Accidental key sk_live_' + 'AbCdEfGhIjKlMnOpQrStUvWxYz1234',
      },
    ], 'replace');

    const res = await publisher.runExport({
      blueprintId: 'bp-pii-matrix-test',
      tenantId: 'acme-corp',
      format: 'json',
    });
    assert.equal(res.status, 201);
    const dl = await publisher.downloadByToken(res.data.downloadLink.token);
    const doc = JSON.parse(dl.buffer.toString('utf8'));
    const row = doc.rows[0];
    assert.equal(row.email, 'a***h@acme.io');
    assert.equal(row.ssn, '*******6789');
    assert.equal(row.phone, '[REDACTED]');
    assert.match(row.userKey, /^sha256:[0-9a-f]{16}$/);
    assert.equal(row.salary, '140000-149999');
    assert.equal(row.secretCol, undefined);
    assert.match(row.note, /REDACTED_STRIPE_SECRET/);
    assert.doesNotMatch(dl.buffer.toString('utf8'), /TOP_SECRET_DROP/);
  });

  await t.test('7. Group-by aggregations compute deterministically and render White-Label A4 HTML with XSS escaping', async () => {
    await publisher.ingestRows('usage_events', [
      { id: 'u-xss', tenantId: 'acme-corp', region: '<script>alert(1)</script>', apiCalls: 5000, latencyMs: 20 },
    ], 'append');

    const res = await publisher.runExport({
      blueprintId: 'bp-usage-analytics-summary',
      tenantId: 'acme-corp',
      format: 'html',
    });
    assert.equal(res.status, 201);
    const dl = await publisher.downloadByToken(res.data.downloadLink.token);
    const html = dl.buffer.toString('utf8');
    assert.match(html, /CLOUDSCALE/);
    assert.match(html, /300,000|300000/);
    assert.doesNotMatch(html, /<script>alert\(1\)<\/script>/);
    assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  });

  await t.test('8. Multi-format deterministic export renders raw UTF-8 BOM CSV (formula-safe), JSON, and NDJSON', async () => {
    await publisher.ingestRows('customer_records', [
      {
        id: 'r2',
        tenantId: 'acme-corp',
        recId: '=CMD|\' /C calc\'!A0',
        email: 'bob@acme.io',
        ssn: '999-88-7766',
        phone: '555-1212',
        userKey: 'usr_2',
        salary: 92000,
        secretCol: 'HIDDEN',
        note: 'Clean note',
      },
    ], 'append');

    const csvRun = await publisher.runExport({
      blueprintId: 'bp-pii-matrix-test',
      tenantId: 'acme-corp',
      format: 'csv',
    });
    assert.equal(csvRun.status, 201);
    const csvDl = await publisher.downloadByToken(csvRun.data.downloadLink.token);
    assert.equal(csvDl.buffer[0], 0xef);
    assert.equal(csvDl.buffer[1], 0xbb);
    assert.equal(csvDl.buffer[2], 0xbf);
    assert.match(csvDl.buffer.toString('utf8'), /'=CMD/);

    const ndRun = await publisher.runExport({
      blueprintId: 'bp-pii-matrix-test',
      tenantId: 'acme-corp',
      format: 'ndjson',
    });
    assert.equal(ndRun.status, 201);
    const ndDl = await publisher.downloadByToken(ndRun.data.downloadLink.token);
    const lines = ndDl.buffer.toString('utf8').trim().split('\n');
    assert.equal(lines.length, 2);
    assert.doesNotThrow(() => JSON.parse(lines[0]));
  });

  await t.test('9. Raw PII Guard blocks unmaskedPii:true with 409 RAW_PII_WAIVER_REQUIRED', async () => {
    const blocked = await publisher.runExport({
      blueprintId: 'bp-pii-matrix-test',
      tenantId: 'acme-corp',
      format: 'json',
      unmaskedPii: true,
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.data.code, 'RAW_PII_WAIVER_REQUIRED');
  });

  await t.test('10. Dual-Control SoD PII Waiver blocks self-approval (409), seals EXWA1, and unlocks unmasked export', async () => {
    const reqWvr = await analyst.requestWaiver({
      blueprintId: 'bp-pii-matrix-test',
      tenantId: 'acme-corp',
      kind: 'unmasked_pii',
      reason: 'Statutory year-end tax reconciliation for Acme CFO',
      ttlDays: 5,
    });
    assert.equal(reqWvr.status, 201);
    const wvrId = reqWvr.data.waiver.id;

    // Self-approval using same actorId via admin key must fail with 409 SELF_APPROVAL_FORBIDDEN
    const sameActorAdmin = new ExportForgeClient({ baseUrl, apiKey: keys.admin, actorId: 'analyst-carol' });
    const selfTry = await sameActorAdmin.decideWaiver(wvrId, 'approve', 'Self approve attempt');
    assert.equal(selfTry.status, 409);
    assert.equal(selfTry.data.code, 'SELF_APPROVAL_FORBIDDEN');

    // Distinct data steward approves -> EXWA1 certificate sealed
    const approved = await steward.decideWaiver(wvrId, 'approve', 'Verified statutory tax ticket #4412');
    assert.equal(approved.status, 200);
    assert.equal(approved.data.waiver.status, 'approved');
    const jwks = (await admin.getJwks()).data;
    assert.equal(verifyCertificateOffline(approved.data.waiver.certificate, jwks).valid, true);

    // Unmasked export now succeeds and contains raw email/ssn
    const rawRun = await publisher.runExport({
      blueprintId: 'bp-pii-matrix-test',
      tenantId: 'acme-corp',
      format: 'json',
      unmaskedPii: true,
    });
    assert.equal(rawRun.status, 201);
    assert.equal(rawRun.data.run.unmaskedPii, true);
    assert.equal(rawRun.data.run.waiverId, wvrId);
    const dl = await publisher.downloadByToken(rawRun.data.downloadLink.token);
    const parsed = JSON.parse(dl.buffer.toString('utf8'));
    assert.ok(parsed.rows.some((r) => r.email === 'alice.smith@acme.io' && r.ssn === '123-45-6789'));
  });

  await t.test('11. Blueprint PATCH invalidates version-bound EXWA1 waiver (blueprintVersionSha256 binding)', async () => {
    await analyst.updateBlueprint('bp-pii-matrix-test', { description: 'v3 bump invalidating old waiver' });
    const blockedAgain = await publisher.runExport({
      blueprintId: 'bp-pii-matrix-test',
      tenantId: 'acme-corp',
      format: 'json',
      unmaskedPii: true,
    });
    assert.equal(blockedAgain.status, 409);
    assert.equal(blockedAgain.data.code, 'RAW_PII_WAIVER_REQUIRED');
  });

  await t.test('12. Row-limit cap blocks oversized export (409 ROW_LIMIT_EXCEEDED) and unlocks via row_limit_override waiver', async () => {
    await publisher.ingestRows('customer_records', [
      { id: 'r3', tenantId: 'acme-corp', recId: 'R-003', email: 'c@acme.io', ssn: '111-11-1111', phone: '1', userKey: 'u3', salary: 50000, note: '' },
      { id: 'r4', tenantId: 'acme-corp', recId: 'R-004', email: 'd@acme.io', ssn: '222-22-2222', phone: '2', userKey: 'u4', salary: 60000, note: '' },
    ], 'append');

    const blocked = await publisher.runExport({
      blueprintId: 'bp-pii-matrix-test',
      tenantId: 'acme-corp',
      format: 'json',
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.data.code, 'ROW_LIMIT_EXCEEDED');

    const wvr = await analyst.requestWaiver({
      blueprintId: 'bp-pii-matrix-test',
      tenantId: 'acme-corp',
      kind: 'row_limit_override',
      maxRowsOverride: 100,
      reason: 'Quarterly bulk archival export approved by operations',
    });
    assert.equal(wvr.status, 201);
    const app = await steward.decideWaiver(wvr.data.waiver.id, 'approve', 'Row cap override approved');
    assert.equal(app.status, 200);

    const ok = await publisher.runExport({
      blueprintId: 'bp-pii-matrix-test',
      tenantId: 'acme-corp',
      format: 'json',
    });
    assert.equal(ok.status, 201);
    assert.equal(ok.data.run.rowCount, 4);
  });

  await t.test('13. Idempotent export execution deduplicates idempotencyKey without duplicating runs', async () => {
    const first = await publisher.runExport({
      blueprintId: 'bp-tenant-billing-ledger',
      tenantId: 'acme-corp',
      format: 'csv',
      idempotencyKey: 'idem-billing-dec-2026',
    });
    assert.equal(first.status, 201);
    assert.equal(first.data.deduplicated, false);

    const second = await publisher.runExport({
      blueprintId: 'bp-tenant-billing-ledger',
      tenantId: 'acme-corp',
      format: 'csv',
      idempotencyKey: 'idem-billing-dec-2026',
    });
    assert.equal(second.status, 200);
    assert.equal(second.data.deduplicated, true);
    assert.equal(second.data.run.id, first.data.run.id);
  });

  await t.test('14. Expiring download link delivers raw bytes with forensic headers and enforces burn-after-N (410)', async () => {
    const res = await publisher.runExport({
      blueprintId: 'bp-tenant-billing-ledger',
      tenantId: 'acme-corp',
      format: 'csv',
      maxDownloads: 2,
      ttlHours: 24,
    });
    assert.equal(res.status, 201);
    const token = res.data.downloadLink.token;

    const dl1 = await publisher.downloadByToken(token);
    assert.equal(dl1.status, 200);
    assert.match(dl1.headers['x-exportforge-watermark'], /^WM-[0-9A-F]{12}$/);
    assert.equal(dl1.headers['x-exportforge-sha256'], res.data.run.payloadSha256);
    assert.equal(dl1.headers['x-exportforge-cert-id'], res.data.run.certificate.certId);

    const dl2 = await publisher.downloadByToken(token);
    assert.equal(dl2.status, 200);

    const dl3 = await publisher.downloadByToken(token);
    assert.equal(dl3.status, 410);
    assert.match(dl3.buffer.toString('utf8'), /DOWNLOAD_LIMIT_REACHED/);
  });

  await t.test('15. Download link revocation blocks access (410 LINK_REVOKED) and expired link returns 410 LINK_EXPIRED', async () => {
    const res = await publisher.runExport({
      blueprintId: 'bp-tenant-billing-ledger',
      tenantId: 'acme-corp',
      format: 'json',
      maxDownloads: 5,
    });
    const link = res.data.downloadLink;
    const rev = await publisher.revokeDownloadLink(link.id, 'Leaked link rotated');
    assert.equal(rev.status, 200);

    const blocked = await publisher.downloadByToken(link.token);
    assert.equal(blocked.status, 410);
    assert.match(blocked.buffer.toString('utf8'), /LINK_REVOKED/);

    // Force-expire another link directly in store to verify TTL guard
    const link2Res = await publisher.issueDownloadLink(res.data.run.id, { ttlHours: 1, maxDownloads: 5 });
    const storedLink = instance.store.state.downloadLinks.find((l) => l.id === link2Res.data.downloadLink.id);
    storedLink.expiresAt = new Date(Date.now() - 60000).toISOString();
    const expiredRes = await publisher.downloadByToken(storedLink.token);
    assert.equal(expiredRes.status, 410);
    assert.match(expiredRes.buffer.toString('utf8'), /LINK_EXPIRED/);
  });

  await t.test('16. Scheduled reports ticker runs due schedules idempotently, seals EXSC1 cert, and respects pause', async () => {
    const pastIso = new Date(Date.now() - 3600 * 1000).toISOString();
    const created = await analyst.createSchedule({
      name: 'Due Daily Billing',
      blueprintId: 'bp-tenant-billing-ledger',
      tenantId: 'acme-corp',
      format: 'csv',
      cadence: 'daily',
      recipients: ['cfo@acme.io'],
      nextRunAt: pastIso,
    });
    assert.equal(created.status, 201);
    const schId = created.data.schedule.id;

    const tick1 = await publisher.tickSchedules({});
    assert.equal(tick1.status, 200);
    const execItem = tick1.data.executed.find((e) => e.scheduleId === schId);
    assert.ok(execItem);
    const jwks = (await admin.getJwks()).data;
    assert.equal(verifyCertificateOffline(execItem.deliveryCert, jwks).valid, true);
    assert.equal(execItem.deliveryCert.certType, 'EXSC1');

    // Immediate second tick does not re-execute schedule
    const tick2 = await publisher.tickSchedules({});
    assert.equal(tick2.data.executed.some((e) => e.scheduleId === schId), false);

    // Pause schedule and confirm force tick skips it
    const pauseRes = await analyst._request('POST', `/api/schedules/${schId}/pause`, { body: { paused: true } });
    assert.equal(pauseRes.status, 200);
    const tickPaused = await publisher.tickSchedules({ forceScheduleId: schId });
    assert.equal(tickPaused.data.executedCount, 0);
  });

  await t.test('17. Global Workspace Freeze (423) and Per-Tenant Freeze (423) block runs, downloads, and strict Gate', async () => {
    const f1 = await steward.setTenantFreeze('globex-inc', true, 'Incident hold');
    assert.equal(f1.status, 200);
    const blockedTenant = await publisher.runExport({
      blueprintId: 'bp-tenant-billing-ledger',
      tenantId: 'globex-inc',
      format: 'csv',
    });
    assert.equal(blockedTenant.status, 423);
    assert.equal(blockedTenant.data.code, 'TENANT_FROZEN');

    const gateTenant = await runtime.evaluateGate({ blueprintId: 'bp-tenant-billing-ledger', tenantId: 'globex-inc' }, { strict: true });
    assert.equal(gateTenant.status, 423);
    await steward.setTenantFreeze('globex-inc', false, 'Cleared');

    await admin.setWorkspaceFreeze(true, 'Maintenance freeze');
    const blockedGlobal = await publisher.runExport({
      blueprintId: 'bp-tenant-billing-ledger',
      tenantId: 'acme-corp',
      format: 'csv',
    });
    assert.equal(blockedGlobal.status, 423);
    assert.equal(blockedGlobal.data.code, 'WORKSPACE_FROZEN');
    await admin.setWorkspaceFreeze(false, 'Resumed');
  });

  await t.test('18. Radar Sweep deduplicates 24h cooldown alerts, expires overdue waivers & seals verifiable EXPS1 cert', async () => {
    // Expire an approved waiver by moving timestamp forward
    const futureIso = new Date(Date.now() + 35 * 86400 * 1000).toISOString();
    const sweep1 = await steward.runRadarSweep(futureIso);
    assert.equal(sweep1.status, 200);
    assert.ok(sweep1.data.expiredWaiversCount >= 1);
    const jwks = (await admin.getJwks()).data;
    assert.equal(verifyCertificateOffline(sweep1.data.postureCert, jwks).valid, true);
    assert.equal(sweep1.data.postureCert.certType, 'EXPS1');

    // Immediate second sweep within 24h cooldown creates 0 duplicate alerts
    const sweep2 = await steward.runRadarSweep(futureIso);
    assert.equal(sweep2.status, 200);
    assert.equal(sweep2.data.newAlertsCount, 0);
  });

  await t.test('19. AES-256-GCM AAD Vault encrypts, requires reason (400), rotates KEK, detects tamper (422) & shreds (410)', async () => {
    const stored = await steward.storeVaultArtifact({
      title: 'DPA Addendum 2026',
      kind: 'compliance_evidence',
      tenantId: 'acme-corp',
      content: 'CONFIDENTIAL_DPA_SIGNED_CONTENT',
    });
    assert.equal(stored.status, 201);
    const artId = stored.data.artifact.id;

    const noReason = await steward.decryptVaultArtifact(artId, '');
    assert.equal(noReason.status, 400);
    assert.equal(noReason.data.code, 'DECRYPT_REASON_REQUIRED');

    const dec1 = await steward.decryptVaultArtifact(artId, 'SOC2 auditor review #99');
    assert.equal(dec1.status, 200);
    assert.equal(dec1.data.content, 'CONFIDENTIAL_DPA_SIGNED_CONTENT');

    const rot = await admin.rotateVaultKey();
    assert.equal(rot.status, 200);
    assert.equal(rot.data.activeVersion, 'kek-v2');
    assert.ok(rot.data.rewrappedCount >= 1);

    const dec2 = await steward.decryptVaultArtifact(artId, 'Verify after KEK rotation');
    assert.equal(dec2.status, 200);
    assert.equal(dec2.data.content, 'CONFIDENTIAL_DPA_SIGNED_CONTENT');
    assert.equal(dec2.data.artifact.kekVersion, 'kek-v2');

    // Tamper ciphertext in store -> must throw 422 VAULT_TAMPER_DETECTED
    const rawRec = instance.store.state.vaultArtifacts.find((a) => a.id === artId);
    const savedCipher = rawRec.ciphertext;
    rawRec.ciphertext = Buffer.from('tampered_bytes_1234').toString('base64');
    const tampered = await steward.decryptVaultArtifact(artId, 'Tamper check');
    assert.equal(tampered.status, 422);
    assert.equal(tampered.data.code, 'VAULT_TAMPER_DETECTED');
    rawRec.ciphertext = savedCipher;

    // Cryptographic shred -> 410 ARTIFACT_SHREDDED
    const shred = await steward.shredVaultArtifact(artId, 'GDPR Art. 17 erasure');
    assert.equal(shred.status, 200);
    const afterShred = await steward.decryptVaultArtifact(artId, 'Post-shred attempt');
    assert.equal(afterShred.status, 410);
    assert.equal(afterShred.data.code, 'ARTIFACT_SHREDDED');
  });

  await t.test('20. Zero-Leakage Customer Portal rejects bad PIN (401), isolates other tenants/internalNotes & runs masked export', async () => {
    const anon = new ExportForgeClient({ baseUrl });
    const badPin = await anon._request('POST', '/api/portal/acme-corp-reports/auth', { body: { pin: '0000' } });
    assert.equal(badPin.status, 401);

    const auth = await anon._request('POST', '/api/portal/acme-corp-reports/auth', { body: { pin: '5924' } });
    assert.equal(auth.status, 200);
    const portalToken = auth.data.token;

    const dataRes = await anon._request('GET', '/api/portal/acme-corp-reports/data', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(dataRes.status, 200);
    const serialized = JSON.stringify(dataRes.data);
    assert.doesNotMatch(serialized, /globex-inc/);
    assert.doesNotMatch(serialized, /internalNotes/);
    assert.doesNotMatch(serialized, /pinHash/);
    // Portal must never expose unmasked PII runs
    assert.ok(dataRes.data.runs.every((r) => r.unmaskedPii === undefined));

    const selfServe = await anon._request('POST', '/api/portal/acme-corp-reports/export', {
      headers: { Authorization: `Bearer ${portalToken}` },
      body: { blueprintId: 'bp-tenant-billing-ledger', format: 'csv' },
    });
    assert.equal(selfServe.status, 201);
    assert.ok(selfServe.data.downloadToken);
    const dl = await anon.downloadByToken(selfServe.data.downloadToken);
    assert.equal(dl.status, 200);
    assert.match(dl.buffer.toString('utf8'), /a\*\*\*n@acme\.io/);
  });

  await t.test('21. Instant portal JTI revocation immediately blocks access (401 TOKEN_REVOKED)', async () => {
    const anon = new ExportForgeClient({ baseUrl });
    const auth = await anon._request('POST', '/api/portal/acme-corp-reports/auth', { body: { pin: '5924' } });
    assert.equal(auth.status, 200);
    const { token, jti } = auth.data;

    const rev = await steward.revokePortalToken(jti);
    assert.equal(rev.status, 200);

    const blocked = await anon._request('GET', '/api/portal/acme-corp-reports/data', {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(blocked.status, 401);
    assert.equal(blocked.data.code, 'TOKEN_REVOKED');
  });

  await t.test('22. 6-role RBAC enforcement isolates observer, app_runtime, publisher, analyst, data_steward, and admin', async () => {
    const obsRun = await observer.runExport({ blueprintId: 'bp-tenant-billing-ledger', tenantId: 'acme-corp', format: 'csv' });
    assert.equal(obsRun.status, 403);
    assert.equal(obsRun.data.code, 'RBAC_FORBIDDEN');

    const rtBp = await runtime.createBlueprint({ name: 'Blocked', datasetKey: 'x', columns: [{ key: 'a' }] });
    assert.equal(rtBp.status, 403);

    const pubWaiverDecide = await publisher.decideWaiver('wvr_fake', 'approve', 'nope');
    assert.equal(pubWaiverDecide.status, 403);

    const anlRotate = await analyst.rotateSigningKey();
    assert.equal(anlRotate.status, 403);

    const stwKey = await steward.createApiKey({ name: 'Blocked', role: 'observer' });
    assert.equal(stwKey.status, 403);

    const obsRuns = await observer.listRuns();
    assert.equal(obsRuns.status, 200);
    assert.ok(obsRuns.data.runs.every((r) => r.internalNotes === '[MASKED]'));
  });

  await t.test('23. Tenant-scoped and blueprint-scoped API keys enforce strict boundaries (403 KEY_SCOPE_FORBIDDEN)', async () => {
    const scopedRes = await admin.createApiKey({
      name: 'Acme Billing Only Key',
      role: 'publisher',
      tenantScope: 'acme-corp',
      blueprintScope: 'bp-tenant-billing-ledger',
    });
    assert.equal(scopedRes.status, 201);
    const scopedClient = new ExportForgeClient({ baseUrl, apiKey: scopedRes.data.key.rawKey });

    const ok = await scopedClient.runExport({
      blueprintId: 'bp-tenant-billing-ledger',
      tenantId: 'acme-corp',
      format: 'json',
    });
    assert.equal(ok.status, 201);

    const wrongTenant = await scopedClient.runExport({
      blueprintId: 'bp-tenant-billing-ledger',
      tenantId: 'globex-inc',
      format: 'json',
    });
    assert.equal(wrongTenant.status, 403);
    assert.equal(wrongTenant.data.code, 'KEY_SCOPE_FORBIDDEN');

    const wrongBp = await scopedClient.runExport({
      blueprintId: 'bp-usage-analytics-summary',
      tenantId: 'acme-corp',
      format: 'json',
    });
    assert.equal(wrongBp.status, 403);
    assert.equal(wrongBp.data.code, 'KEY_SCOPE_FORBIDDEN');
  });

  await t.test('24. Dual-key zero-downtime Ed25519 JWKS rotation keeps old EXPR1 certs valid and detects tampering', async () => {
    const oldRun = (await admin.listRuns()).data.runs[0];
    const oldCert = oldRun.certificate;

    const rot = await admin.rotateSigningKey();
    assert.equal(rot.status, 200);
    assert.notEqual(rot.data.activeKid, rot.data.previousKid);

    const jwks = (await admin.getJwks()).data;
    assert.equal(jwks.keys.length, 2);
    assert.equal(verifyCertificateOffline(oldCert, jwks).valid, true);

    const tamperedCert = JSON.parse(JSON.stringify(oldCert));
    tamperedCert.payload.rowCount = 999999;
    const tamperedCheck = verifyCertificateOffline(tamperedCert, jwks);
    assert.equal(tamperedCheck.valid, false);

    const apiCheckOk = await admin.verifyCertificate(oldCert);
    assert.equal(apiCheckOk.status, 200);
    const apiCheckBad = await admin.verifyCertificate(tamperedCert);
    assert.equal(apiCheckBad.status, 422);
  });

  await t.test('25. Hardened SSRF guard blocks metadata, IPv4-mapped IPv6, decimal/hex/octal IPs, private IPs, creds & file://', async () => {
    const badUrls = [
      'http://169.254.169.254/latest/meta-data/',
      'http://metadata.google.internal/computeMetadata/v1/',
      'http://[::ffff:169.254.169.254]/latest/meta-data/',
      'http://[::ffff:127.0.0.1]/admin',
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://0177.0.0.1/hook',
      'http://10.0.0.5/internal',
      'http://192.168.1.10/internal',
      'http://127.0.0.1:9999/hook',
      'https://user:pass@hooks.example.com/wh',
      'file:///etc/passwd',
    ];
    for (const url of badUrls) {
      const res = await admin.registerWebhook({ name: 'SSRF Test', url, allowLocalhost: false });
      assert.equal(res.status, 400, `Expected SSRF block for ${url}, got ${res.status}`);
      assert.match(res.data.code, /^SSRF_/);
    }
  });

  await t.test('26. Real local webhook delivery, dual-secret HMAC rotation, middleware verification, and 1-click replay', async () => {
    const received = [];
    const sink = http.createServer((req, res) => {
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
    await new Promise((r) => sink.listen(0, '127.0.0.1', r));
    const sinkPort = sink.address().port;

    try {
      const reg = await admin.registerWebhook({
        name: 'Local Sink',
        url: `http://127.0.0.1:${sinkPort}/hook`,
        events: ['webhook.test', 'export.completed'],
        allowLocalhost: true,
      });
      assert.equal(reg.status, 201);
      const hook = reg.data.webhook;

      const testDel = await admin.testWebhook(hook.id);
      assert.equal(testDel.status, 200);
      assert.equal(testDel.data.delivery.status, 'delivered');
      assert.equal(received.length, 1);

      // Verify via Express middleware
      const mw1 = exportForgeWebhookMiddleware({ secret: hook.secret });
      let nextCalled = false;
      mw1({ headers: received[0].headers, rawBody: received[0].rawBody }, {}, () => { nextCalled = true; });
      assert.equal(nextCalled, true);

      // Rotate secret -> verify dual-secret header validates against both old and new secrets
      const rot = await admin.rotateWebhookSecret(hook.id);
      assert.equal(rot.status, 200);
      const replayed = await admin.replayDelivery(testDel.data.delivery.id);
      assert.equal(replayed.status, 200);
      assert.equal(replayed.data.delivery.isReplay, true);
      assert.equal(received.length, 2);

      const mwOld = exportForgeWebhookMiddleware({ secret: rot.data.previousSecret });
      let oldOk = false;
      mwOld({ headers: received[1].headers, rawBody: received[1].rawBody }, {}, () => { oldOk = true; });
      assert.equal(oldOk, true);

      const mwNew = exportForgeWebhookMiddleware({ secret: rot.data.secret });
      let newOk = false;
      mwNew({ headers: received[1].headers, rawBody: received[1].rawBody }, {}, () => { newOk = true; });
      assert.equal(newOk, true);
    } finally {
      await new Promise((r) => sink.close(r));
    }
  });

  await t.test('27. Tamper-evident SHA-256 audit chain verifies intact state and catches entry tampering', async () => {
    const ok = await admin.verifyAuditChain();
    assert.equal(ok.status, 200);
    assert.equal(ok.data.valid, true);

    const origAction = instance.store.state.auditLog[0].action;
    instance.store.state.auditLog[0].action = 'tampered.action';
    const bad = await admin.verifyAuditChain();
    assert.equal(bad.data.valid, false);
    assert.equal(bad.data.reason, 'ENTRY_HASH_TAMPERED');
    instance.store.state.auditLog[0].action = origAction;
    assert.equal((await admin.verifyAuditChain()).data.valid, true);
  });

  await t.test('28. Formula-safe governance CSV exports include raw wire-byte UTF-8 BOM and neutralize formula injection', async () => {
    await publisher.runExport({
      blueprintId: 'bp-tenant-billing-ledger',
      tenantId: 'acme-corp',
      format: 'json',
      notes: '=HYPERLINK("http://evil.example","Click")',
    });

    const csvRes = await admin.exportRunsCsvRaw();
    assert.equal(csvRes.status, 200);
    assert.equal(csvRes.buffer[0], 0xef);
    assert.equal(csvRes.buffer[1], 0xbb);
    assert.equal(csvRes.buffer[2], 0xbf);
    assert.match(csvRes.buffer.toString('utf8'), /'=HYPERLINK/);

    const linksCsv = await admin._request('GET', '/api/exports/links.csv', { rawBuffer: true });
    assert.equal(linksCsv.buffer[0], 0xef);
    const auditCsv = await admin._request('GET', '/api/exports/audit.csv', { rawBuffer: true });
    assert.equal(auditCsv.buffer[0], 0xef);
  });

  await t.test('29. Printable A4 Governance Pack HTML escapes XSS, Forensic Bundle strips secrets & Prometheus exposes gauges', async () => {
    await publisher.runExport({
      blueprintId: 'bp-tenant-billing-ledger',
      tenantId: 'acme-corp',
      format: 'json',
      notes: '<img src=x onerror=alert(9)>',
    });

    const htmlRes = await admin.exportGovernanceHtml();
    assert.equal(htmlRes.status, 200);
    assert.doesNotMatch(htmlRes.raw, /<img src=x onerror=alert\(9\)>/);
    assert.match(htmlRes.raw, /&lt;img src=x onerror=alert\(9\)&gt;/);

    const bundle = await admin._request('GET', '/api/exports/forensic-bundle.json');
    assert.equal(bundle.status, 200);
    const bundleStr = JSON.stringify(bundle.data);
    assert.doesNotMatch(bundleStr, /privatePem/);
    assert.doesNotMatch(bundleStr, /portalSecret/);

    const met = await admin._request('GET', '/metrics');
    assert.equal(met.status, 200);
    assert.match(met.raw, /exportforge_posture_score/);
    assert.match(met.raw, /exportforge_runs_total/);
  });

  await t.test('30. Live SSE stream delivers real-time export.completed event', async () => {
    const ssePromise = new Promise((resolve, reject) => {
      const req = http.get(
        `${baseUrl}/api/stream`,
        { headers: { Authorization: `Bearer ${keys.admin}` } },
        (res) => {
          let buf = '';
          res.on('data', (chunk) => {
            buf += chunk.toString('utf8');
            if (buf.includes('event: export.completed')) {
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

    await new Promise((r) => setTimeout(r, 80));
    await publisher.runExport({
      blueprintId: 'bp-tenant-billing-ledger',
      tenantId: 'acme-corp',
      format: 'json',
    });

    const sseOutput = await ssePromise;
    assert.match(sseOutput, /event: export\.completed/);
  });

  await t.test('31. Official SDK requireExportComplianceGate middleware allows clean export and blocks unwaived raw PII (409)', async () => {
    const mw = requireExportComplianceGate({ client: runtime });

    let allowedNext = false;
    const reqAllow = { body: { blueprintId: 'bp-tenant-billing-ledger', tenantId: 'acme-corp', unmaskedPii: false } };
    await mw(reqAllow, {}, () => { allowedNext = true; });
    assert.equal(allowedNext, true);
    assert.equal(reqAllow.exportGate.decision, 'ALLOW');

    let capturedStatus = 0;
    let capturedJson = null;
    const mockRes = {
      status(code) {
        capturedStatus = code;
        return { json(obj) { capturedJson = obj; } };
      },
    };
    await mw(
      { body: { blueprintId: 'bp-tenant-billing-ledger', tenantId: 'acme-corp', unmaskedPii: true } },
      mockRes,
      () => { assert.fail('Should not call next on blocked raw PII'); }
    );
    assert.equal(capturedStatus, 409);
    assert.equal(capturedJson.code, 'EXPORT_GATE_BLOCKED');
  });

  await t.test('32. Official Async CLI executes lint-blueprint, export-gate (exit 0/2), verify-cert, and status', async () => {
    const cliPath = path.join(ROOT, 'bin', 'exportforge.js');
    const bpFile = path.join(tmp.dir, 'bp.json');
    fs.writeFileSync(bpFile, JSON.stringify({
      name: 'CLI Blueprint',
      datasetKey: 'orders',
      columns: [{ key: 'id', piiClass: 'none', maskStrategy: 'none' }],
    }));

    const lintOk = await execFileAsync(process.execPath, [cliPath, 'lint-blueprint', bpFile]);
    assert.equal(JSON.parse(lintOk.stdout).valid, true);

    const gateAllow = await execFileAsync(process.execPath, [
      cliPath, 'export-gate',
      '--blueprint', 'bp-tenant-billing-ledger',
      '--tenant', 'acme-corp',
      '--server', baseUrl,
      '--api-key', keys.app_runtime,
    ]);
    assert.equal(JSON.parse(gateAllow.stdout).decision, 'ALLOW');

    let gateBlockedCode = 0;
    try {
      await execFileAsync(process.execPath, [
        cliPath, 'export-gate',
        '--blueprint', 'bp-tenant-billing-ledger',
        '--tenant', 'acme-corp',
        '--unmasked-pii',
        '--server', baseUrl,
        '--api-key', keys.app_runtime,
      ]);
    } catch (err) {
      gateBlockedCode = err.code;
    }
    assert.equal(gateBlockedCode, 2);

    const certFile = path.join(tmp.dir, 'cert.json');
    const latestRun = (await admin.listRuns()).data.runs[0];
    fs.writeFileSync(certFile, JSON.stringify(latestRun.certificate));
    const verifyOut = await execFileAsync(process.execPath, [
      cliPath, 'verify-cert', certFile, '--jwks', `${baseUrl}/.well-known/jwks.json`,
    ]);
    assert.equal(JSON.parse(verifyOut.stdout).valid, true);

    const statusOut = await execFileAsync(process.execPath, [
      cliPath, 'status', '--server', baseUrl, '--api-key', keys.admin,
    ]);
    assert.equal(JSON.parse(statusOut.stdout).product, 'ExportForge');
  });

  await t.test('33. Prototype-pollution defense strips __proto__/constructor/prototype across API ingestion', async () => {
    const rawPayload = '{"rows":[{"id":"p1","tenantId":"acme-corp","invoiceId":"INV-P1","__proto__":{"polluted":true},"constructor":{"prototype":{"hacked":true}}}]}';
    const res = await new Promise((resolve, reject) => {
      const target = new URL(`${baseUrl}/api/datasets/billing_invoices/rows`);
      const req = http.request(
        {
          hostname: target.hostname,
          port: target.port,
          path: target.pathname,
          method: 'POST',
          headers: {
            Authorization: `Bearer ${keys.publisher}`,
            'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(rawPayload),
          },
        },
        (r) => {
          const chunks = [];
          r.on('data', (c) => chunks.push(c));
          r.on('end', () => resolve({ status: r.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
        }
      );
      req.on('error', reject);
      req.write(rawPayload);
      req.end();
    });
    assert.equal(res.status, 201);
    assert.equal(({}).polluted, undefined);
    assert.equal(({}).hacked, undefined);
  });

  await t.test('34. API key revocation immediately blocks subsequent requests with 401 INVALID_API_KEY', async () => {
    const issued = await admin.createApiKey({ name: 'Temp Key', role: 'observer' });
    const tempClient = new ExportForgeClient({ baseUrl, apiKey: issued.data.key.rawKey });
    assert.equal((await tempClient.getSummary()).status, 200);

    const rev = await admin.revokeApiKey(issued.data.key.id);
    assert.equal(rev.status, 200);

    const blocked = await tempClient.getSummary();
    assert.equal(blocked.status, 401);
    assert.equal(blocked.data.code, 'INVALID_API_KEY');
  });

  await t.test('35. Strict CSP header & Static UI hygiene (zero inline scripts, inline handlers, inline styles, or innerHTML)', async () => {
    const idx = await admin._request('GET', '/');
    assert.equal(idx.status, 200);
    assert.match(idx.headers['content-security-policy'], /script-src 'self'/);
    assert.match(idx.headers['content-security-policy'], /style-src 'self'/);

    const htmlFiles = ['index.html', 'portal.html'];
    for (const f of htmlFiles) {
      const content = fs.readFileSync(path.join(ROOT, 'public', f), 'utf8');
      assert.doesNotMatch(content, /<script(?![^>]*\bsrc=)/i, `Inline <script> found in ${f}`);
      assert.doesNotMatch(content, /\son[a-z]+\s*=/i, `Inline event handler found in ${f}`);
      assert.doesNotMatch(content, /\sstyle\s*=/i, `Inline style attribute found in ${f}`);
    }

    const jsFiles = ['app.js', 'portal.js', 'widget.js'];
    for (const f of jsFiles) {
      const content = fs.readFileSync(path.join(ROOT, 'public', f), 'utf8');
      assert.doesNotMatch(content, /\.innerHTML\s*=/i, `innerHTML assignment found in ${f}`);
    }
  });

  await t.test('36. 100% UI-to-API route parity and atomic JSON disk persistence reload', async () => {
    const appJs = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');
    const portalJs = fs.readFileSync(path.join(ROOT, 'public', 'portal.js'), 'utf8');
    const serverJs = fs.readFileSync(path.join(ROOT, 'src', 'server.js'), 'utf8');

    const staticRoutes = Array.from(appJs.matchAll(/['"`](\/api\/[a-z0-9/_.-]+)['"`]/gi)).map((m) => m[1]);
    assert.ok(staticRoutes.length >= 15);
    for (const r of staticRoutes) {
      assert.ok(serverJs.includes(r), `UI route ${r} missing from src/server.js`);
    }
    assert.match(portalJs, /\/api\/portal\//);

    // Reload persisted JSON state into a brand-new server instance
    const reloaded = createExportForgeServer({ filePath: tmp.file, seedDemo: false });
    assert.equal(reloaded.store.loadedFromDisk, true);
    assert.equal(reloaded.store.state.blueprints.length, instance.store.state.blueprints.length);
    assert.equal(reloaded.store.state.exportRuns.length, instance.store.state.exportRuns.length);
    assert.equal(reloaded.store.verifyAuditChain().valid, true);
    await reloaded.close();
  });
});
