'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');
const { promisify } = require('util');

const execFileAsync = promisify(execFile);

const { createApp, STRICT_CSP } = require('../src/server');
const { ImportForgeStore } = require('../src/store');
const {
  ImportForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  importForgeWebhookMiddleware,
  requireCleanImportSession,
} = require('../sdk');
const { parseCsvText, damerauLevenshtein } = require('../src/parser-mapper');
const { parseCurrencyToCents } = require('../src/transform-validator');

test('ImportForge Commercial Customer CSV/JSON Importer Suite (36 Tests)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'importforge-test-'));
  const dataFile = path.join(tmpDir, 'importforge-state.json');

  const app = createApp({ dataFile, seed: true, allowLocalhostWebhooks: true });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const port = app.server.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;
  const keys = app.seedInfo.demoKeys;

  const adminClient = new ImportForgeClient({ baseUrl, apiKey: keys.admin });
  const engClient = new ImportForgeClient({ baseUrl, apiKey: keys.import_engineer });
  const opsClient = new ImportForgeClient({ baseUrl, apiKey: keys.onboarding_ops });
  const govClient = new ImportForgeClient({ baseUrl, apiKey: keys.data_governance });
  const appClient = new ImportForgeClient({ baseUrl, apiKey: keys.app_runtime });
  const obsClient = new ImportForgeClient({ baseUrl, apiKey: keys.observer });

  t.after(async () => {
    await app.closeServer();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  let seededCommitCert = null;
  let dirtySessionId = null;
  let highVolSessionId = null;
  let pendingWaiverId = null;
  let createdVaultArtifactId = null;

  await t.test('1. Health endpoint, public summary, widget.js, and Ed25519 JWKS work without auth', async () => {
    const pubClient = new ImportForgeClient({ baseUrl });
    const health = await pubClient.health();
    assert.equal(health.status, 200);
    assert.equal(health.json.service, 'importforge');

    const summary = await pubClient.request('GET', '/api/public/summary');
    assert.equal(summary.status, 200);
    assert.equal(summary.json.blueprintCount, 3);

    const jwks = await pubClient.getJwks();
    assert.equal(jwks.status, 200);
    assert.equal(jwks.json.keys.length, 1);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');

    const widget = await pubClient.request('GET', '/widget.js');
    assert.equal(widget.status, 200);
    assert.ok(widget.text.includes('attachShadow'));
  });

  await t.test('2. Seeded demo workspace populates 3 blueprints, 3 sessions, IFCM1 commit cert, and valid IFPS1 cert', async () => {
    const bps = await adminClient.listBlueprints();
    assert.equal(bps.status, 200);
    assert.equal(bps.json.blueprints.length, 3);

    const sessions = await adminClient.request('GET', '/api/sessions');
    assert.equal(sessions.status, 200);
    assert.equal(sessions.json.sessions.length, 3);
    dirtySessionId = sessions.json.sessions.find((s) => s.quarantineCount === 2).id;
    highVolSessionId = sessions.json.sessions.find((s) => s.blueprintKey === 'saas_invoices').id;

    const commits = await adminClient.request('GET', '/api/commits');
    assert.equal(commits.json.commits.length, 1);
    seededCommitCert = commits.json.commits[0].certificate;
    assert.equal(seededCommitCert.certType, 'IFCM1');

    const jwks = (await adminClient.getJwks()).json;
    const verifiedCommit = verifyCertificateOffline(seededCommitCert, jwks);
    assert.equal(verifiedCommit.valid, true);

    const certs = (await adminClient.request('GET', '/api/certificates')).json.certificates;
    const postureCert = certs.find((c) => c.certType === 'IFPS1');
    assert.ok(postureCert);
    assert.equal(verifyCertificateOffline(postureCert, jwks).valid, true);
  });

  await t.test('3. Zero-eval Blueprint Linter validates clean schemas and blocks eval/ReDoS/unmasked PII (409)', async () => {
    const badRes = await adminClient.createBlueprint({
      blueprintKey: 'bad_schema',
      name: 'Unsafe Schema',
      domain: 'crm',
      columns: [
        { key: 'code', type: 'string', pattern: '(a+)+$', description: 'eval(process.env.SECRET)' },
        { key: 'ssn', type: 'string', pii: true, maskInLogs: false },
      ],
    });
    assert.equal(badRes.status, 409);
    assert.equal(badRes.json.code, 'BLUEPRINT_LINT_BLOCKED');
    const codes = badRes.json.lint.errors.map((e) => e.code);
    assert.ok(codes.includes('UNSAFE_EXPRESSION_BLOCKED'));
    assert.ok(codes.includes('REDOS_PATTERN_BLOCKED'));
    assert.ok(codes.includes('UNMASKED_PII_POLICY_VIOLATION'));
  });

  await t.test('4. Blueprint creation computes canonical SHA-256, PATCH bumps version & archives history, exports JSON Schema & BOM CSV template', async () => {
    const created = await engClient.createBlueprint({
      blueprintKey: 'partner_accounts',
      name: 'Partner Accounts',
      domain: 'partners',
      columns: [
        { key: 'partner_email', label: 'Partner Email', aliases: ['email'], type: 'email', required: true, unique: true, pii: true },
        { key: 'tier', label: 'Tier', type: 'enum', required: true, enumValues: ['silver', 'gold', 'platinum'] },
      ],
    });
    assert.equal(created.status, 201);
    const v1Hash = created.json.blueprint.blueprintVersionSha256;
    assert.equal(v1Hash.length, 64);

    const patched = await engClient.request('PATCH', '/api/blueprints/partner_accounts', {
      name: 'Partner Accounts v2',
      maxErrorRatePct: 5,
    });
    assert.equal(patched.status, 200);
    assert.equal(patched.json.blueprint.version, 2);
    assert.equal(patched.json.blueprint.revisions.length, 1);
    assert.notEqual(patched.json.blueprint.blueprintVersionSha256, v1Hash);

    const schema = await engClient.request('GET', '/api/blueprints/partner_accounts/json-schema');
    assert.equal(schema.status, 200);
    assert.equal(schema.json.properties.partner_email.format, 'email');

    const tpl = await engClient.request('GET', '/api/blueprints/partner_accounts/template.csv');
    assert.equal(tpl.status, 200);
    assert.equal(tpl.buffer[0], 0xEF);
    assert.equal(tpl.buffer[1], 0xBB);
    assert.equal(tpl.buffer[2], 0xBF);
  });

  await t.test('5. Pure-JS RFC 4180 CSV parser handles BOM, semicolon delimiter, multiline quotes, and escaped double quotes', async () => {
    const csv = '\uFEFF"Email";"Full Name";"Note"\r\n"a@b.com";"Jane ""JJ"" Doe";"Line 1\nLine 2"\r\n';
    const parsed = parseCsvText(csv);
    assert.equal(parsed.delimiter, ';');
    assert.deepEqual(parsed.headers, ['Email', 'Full Name', 'Note']);
    assert.equal(parsed.rows.length, 1);
    assert.equal(parsed.rows[0]['Full Name'], 'Jane "JJ" Doe');
    assert.equal(parsed.rows[0].Note, 'Line 1\nLine 2');
    assert.equal(damerauLevenshtein('emial', 'email'), 1);
  });

  await t.test('6. Damerau-Levenshtein + Alias + Sample-Type Fuzzy Column Auto-Mapper maps typos and messy customer headers', async () => {
    const preview = await opsClient.previewAutoMap({
      blueprintKey: 'crm_contacts',
      content: [
        'Work Emial,Customer Full Nmae,Org Name,Moblie,Lead Status,Annual ARR',
        'maya@beta.io,Maya Lin,Beta Inc,(212) 555-0199,SQL,$84,250.50',
      ].join('\n'),
    });
    assert.equal(preview.status, 200);
    assert.equal(preview.json.mapping['Work Emial'], 'email');
    assert.equal(preview.json.mapping['Customer Full Nmae'], 'full_name');
    assert.equal(preview.json.mapping['Org Name'], 'company');
    assert.equal(preview.json.mapping.Moblie, 'phone');
    assert.equal(preview.json.mapping['Lead Status'], 'lifecycle_stage');
    assert.equal(preview.json.mapping['Annual ARR'], 'annual_revenue_cents');
    assert.equal(preview.json.missingRequiredColumns.length, 0);
  });

  await t.test('7. Exact integer-cent currency parsing, E.164 phone normalization, US date parsing & formula prefix stripping', async () => {
    assert.equal(parseCurrencyToCents('$1,234.56'), 123456);
    assert.equal(parseCurrencyToCents('($49.95)'), -4995);
    assert.equal(parseCurrencyToCents('0.10'), 10);

    const created = await opsClient.createSession({
      blueprintKey: 'crm_contacts',
      customerId: 'cust_delta',
      customerName: 'Delta Labs',
      content: [
        'email,full_name,company,phone,lifecycle_stage,annual_revenue_cents',
        '  CTO@DELTA.IO ,=cmd|calc!A0Delta Lead,Delta   Labs,(415) 555-0177,CUSTOMER,"$12,345.67"',
      ].join('\n'),
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.session.validCount, 1);
    const row = created.json.validRowsPreview[0].data;
    assert.equal(row.email, 'cto@delta.io');
    assert.equal(row.phone, '+14155550177');
    assert.equal(row.lifecycle_stage, 'customer');
    assert.equal(row.annual_revenue_cents, 1234567);
    assert.ok(!row.full_name.startsWith('='));
  });

  await t.test('8. Row validator catches invalid email, enum, single unique duplicates, composite unique duplicates & raw secrets', async () => {
    const res = await opsClient.createSession({
      blueprintKey: 'saas_invoices',
      customerId: 'cust_errtest',
      customerName: 'Error Test Co',
      content: [
        'invoice_number,customer_code,issued_date,amount_cents,paid',
        'INV-1,C1,2026-05-01,$100.00,true',
        'INV-1,C1,2026-05-02,$200.00,false',
        'sk_live_' + '51AbCdEfGhIjKlMnOpQrStUvWx,C2,bad-date,notmoney,maybe',
      ].join('\n'),
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.session.validCount, 1);
    assert.equal(res.json.session.quarantineCount, 2);
    assert.equal(res.json.session.secretDetections, 1);

    const q2Codes = res.json.quarantineRows[0].errors.map((e) => e.code);
    assert.ok(q2Codes.includes('DUPLICATE_COMPOSITE_KEY'));

    const q3Codes = res.json.quarantineRows[1].errors.map((e) => e.code);
    assert.ok(q3Codes.includes('SECRET_DETECTED_IN_CELL'));
    assert.ok(q3Codes.includes('INVALID_DATE'));
    assert.ok(q3Codes.includes('INVALID_CURRENCY'));
    assert.ok(q3Codes.includes('INVALID_BOOLEAN'));
  });

  await t.test('9. Inline Quarantine Row Patching repairs dirty rows and transitions session to 100% valid without re-upload', async () => {
    const before = await opsClient.getSession(dirtySessionId);
    assert.equal(before.json.session.quarantineCount, 2);

    const patched = await opsClient.patchQuarantine(dirtySessionId, [
      { rowNumber: 2, values: { email: 'elena@acme-eu.example', lifecycle_stage: 'customer' } },
      { rowNumber: 3, values: { email: 'david.unique@acme-eu.example' } },
    ]);
    assert.equal(patched.status, 200);
    assert.equal(patched.json.appliedCount, 2);
    assert.equal(patched.json.session.quarantineCount, 0);
    assert.equal(patched.json.session.validCount, 4);
  });

  await t.test('10. Custom column remapping endpoint re-validates session and clears missingRequiredColumns', async () => {
    const sess = await opsClient.createSession({
      blueprintKey: 'crm_contacts',
      customerId: 'cust_remap',
      customerName: 'Remap Inc',
      content: 'col_a,col_b,col_c\nzoe@remap.io,Zoe Kim,Remap Inc\n',
    });
    assert.equal(sess.status, 201);
    assert.equal(sess.json.session.status, 'mapped_incomplete');

    const remapped = await opsClient.request('PATCH', `/api/sessions/${sess.json.session.id}/mapping`, {
      mapping: { col_a: 'email', col_b: 'full_name', col_c: 'company' },
    });
    assert.equal(remapped.status, 200);
    assert.equal(remapped.json.session.status, 'validated');
    assert.equal(remapped.json.session.validCount, 1);
  });

  await t.test('11. Idempotent Commit seals IFCM1 cert, vaults staging payload, and deduplicates idempotencyKey', async () => {
    const c1 = await opsClient.commitSession(dirtySessionId, { idempotencyKey: 'idem-emea-001' });
    assert.equal(c1.status, 200);
    assert.equal(c1.json.deduplicated, false);
    assert.equal(c1.json.commit.committedRowCount, 4);
    assert.equal(c1.json.certificate.certType, 'IFCM1');
    createdVaultArtifactId = c1.json.commit.vaultArtifactId;

    const c2 = await opsClient.commitSession(dirtySessionId, { idempotencyKey: 'idem-emea-001' });
    assert.equal(c2.status, 200);
    assert.equal(c2.json.deduplicated, true);
    assert.equal(c2.json.commit.id, c1.json.commit.id);

    const dup = await opsClient.commitSession(dirtySessionId, { idempotencyKey: 'idem-emea-002' });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'SESSION_ALREADY_COMMITTED');
  });

  await t.test('12. 1-Click Atomic Rollback reverts committed rows, seals verifiable IFRB1 cert, and blocks double-rollback', async () => {
    const commits = (await adminClient.request('GET', '/api/commits')).json.commits;
    const emeaCommit = commits.find((c) => c.sessionId === dirtySessionId);
    assert.ok(emeaCommit);

    const rb = await engClient.rollbackCommit(emeaCommit.id, 'Customer uploaded wrong EMEA cohort');
    assert.equal(rb.status, 200);
    assert.equal(rb.json.rollback.revertedRowCount, 4);
    assert.equal(rb.json.rollback.revertedRecordIds.length, 4);
    assert.equal(rb.json.certificate.certType, 'IFRB1');

    const jwks = (await adminClient.getJwks()).json;
    assert.equal(verifyCertificateOffline(rb.json.certificate, jwks).valid, true);

    const rb2 = await engClient.rollbackCommit(emeaCommit.id, 'Second attempt');
    assert.equal(rb2.status, 409);
    assert.equal(rb2.json.code, 'ALREADY_ROLLED_BACK');
  });

  await t.test('13. Governance row-threshold gate blocks high-volume commit (409) until Dual-Control SoD waiver (IFWA1) is approved', async () => {
    const blocked = await engClient.commitSession(highVolSessionId, { idempotencyKey: 'highvol-1' });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.code, 'GOVERNANCE_WAIVER_REQUIRED');

    const waivers = (await adminClient.request('GET', '/api/waivers')).json.waivers;
    pendingWaiverId = waivers.find((w) => w.sessionId === highVolSessionId && w.status === 'pending').id;

    // Self-approval test: create a waiver as admin and try to approve as same admin
    const selfReq = await adminClient.request('POST', '/api/waivers', {
      sessionId: highVolSessionId,
      reason: 'Testing strict self-approval SoD guard',
    });
    assert.equal(selfReq.status, 201);
    const selfApprove = await adminClient.request('POST', `/api/waivers/${selfReq.json.waiver.id}/approve`, {
      notes: 'Trying to self-approve',
    });
    assert.equal(selfApprove.status, 409);
    assert.equal(selfApprove.json.code, 'SELF_APPROVAL_FORBIDDEN');

    // Independent Data Governance approves engineer's waiver -> seals IFWA1
    const approved = await govClient.request('POST', `/api/waivers/${pendingWaiverId}/approve`, {
      notes: 'Verified Globex invoice backfill controls',
    });
    assert.equal(approved.status, 200);
    assert.equal(approved.json.waiver.certificate.certType, 'IFWA1');

    const jwks = (await adminClient.getJwks()).json;
    assert.equal(verifyCertificateOffline(approved.json.waiver.certificate, jwks).valid, true);

    // Now high-volume commit succeeds!
    const committed = await engClient.commitSession(highVolSessionId, { idempotencyKey: 'highvol-2' });
    assert.equal(committed.status, 200);
    assert.equal(committed.json.commit.waiverId, pendingWaiverId);
  });

  await t.test('14. Waiver rejection & expired waiver auto-reversion during Radar Sweep', async () => {
    const sess = await opsClient.createSession({
      blueprintKey: 'crm_contacts',
      customerId: 'cust_wav',
      customerName: 'Waiver Co',
      content: 'email,full_name,company\nwav@co.io,Wav User,Waiver Co\n',
    });
    const wRej = await engClient.request('POST', '/api/waivers', {
      sessionId: sess.json.session.id,
      reason: 'Will be rejected by governance',
    });
    const rej = await govClient.request('POST', `/api/waivers/${wRej.json.waiver.id}/reject`, { notes: 'Unneeded' });
    assert.equal(rej.status, 200);
    assert.equal(rej.json.waiver.status, 'rejected');

    const wExp = await engClient.request('POST', '/api/waivers', {
      sessionId: sess.json.session.id,
      reason: 'Short lived waiver for expiry sweep test',
      expiresAt: new Date(Date.now() + 1000).toISOString(),
    });
    await govClient.request('POST', `/api/waivers/${wExp.json.waiver.id}/approve`, { notes: 'Short approve' });

    const sweep = await adminClient.request('POST', '/api/radar/sweep', { nowMs: Date.now() + 10000 });
    assert.equal(sweep.status, 200);
    assert.ok(sweep.json.expiredWaivers.some((w) => w.id === wExp.json.waiver.id));
  });

  await t.test('15. Reliability Radar Sweep deduplicates 24h cooldown alerts and seals verifiable IFPS1 cert', async () => {
    const s1 = await adminClient.request('POST', '/api/radar/sweep', {});
    assert.equal(s1.status, 200);
    assert.equal(s1.json.postureCertificate.certType, 'IFPS1');
    const firstAlertCount = s1.json.totalAlerts;

    const s2 = await adminClient.request('POST', '/api/radar/sweep', {});
    assert.equal(s2.status, 200);
    assert.equal(s2.json.newAlerts.length, 0);
    assert.equal(s2.json.totalAlerts, firstAlertCount);
  });

  await t.test('16. Global Workspace Freeze (423) and Blueprint Freeze (423) block Import Gate until unfrozen', async () => {
    await adminClient.request('POST', '/api/workspace/freeze', { frozen: true, reason: 'DB maintenance' });
    const g1 = await adminClient.evaluateGate({ blueprintKey: 'crm_contacts' });
    assert.equal(g1.status, 423);
    assert.equal(g1.json.code, 'WORKSPACE_FROZEN');

    await adminClient.request('POST', '/api/workspace/freeze', { frozen: false });

    await govClient.request('POST', '/api/blueprints/crm_contacts/freeze', { frozen: true, reason: 'Schema migration' });
    const g2 = await adminClient.evaluateGate({ blueprintKey: 'crm_contacts' });
    assert.equal(g2.status, 423);
    assert.equal(g2.json.code, 'BLUEPRINT_FROZEN');

    await govClient.request('POST', '/api/blueprints/crm_contacts/freeze', { frozen: false });
    const g3 = await adminClient.evaluateGate({ blueprintKey: 'crm_contacts' });
    assert.equal(g3.status, 200);
    assert.equal(g3.json.decision, 'ALLOW');
  });

  await t.test('17. StrictZeroQuarantine Gate blocks partial session (409) while standard Gate allows WARN', async () => {
    const sess = await opsClient.createSession({
      blueprintKey: 'crm_contacts',
      customerId: 'cust_partial',
      customerName: 'Partial Co',
      content: [
        'email,full_name,company',
        'ok1@p.io,Good One,Partial Co',
        'ok2@p.io,Good Two,Partial Co',
        'ok3@p.io,Good Three,Partial Co',
        'ok4@p.io,Good Four,Partial Co',
        'bad-email,Bad Five,Partial Co',
      ].join('\n'),
    });
    const sid = sess.json.session.id;

    const standard = await adminClient.evaluateGate({ sessionId: sid, strictZeroQuarantine: false });
    assert.equal(standard.status, 200);
    assert.equal(standard.json.decision, 'WARN');

    const strict = await adminClient.evaluateGate({ sessionId: sid, strictZeroQuarantine: true });
    assert.equal(strict.status, 409);
    assert.equal(strict.json.code, 'QUARANTINE_ROWS_BLOCKING');
  });

  await t.test('18. AES-256-GCM AAD Staging PII Vault encrypts, requires decrypt reason, rotates KEK, and detects tampering (422)', async () => {
    const noReason = await govClient.request('POST', `/api/vault/artifacts/${createdVaultArtifactId}/decrypt`, { reason: '' });
    assert.equal(noReason.status, 400);

    const dec1 = await govClient.request('POST', `/api/vault/artifacts/${createdVaultArtifactId}/decrypt`, {
      reason: 'Compliance verification of committed EMEA rows',
    });
    assert.equal(dec1.status, 200);
    assert.ok(dec1.json.plaintext.includes('elena@acme-eu.example'));

    const rot = await adminClient.request('POST', '/api/vault/rotate-kek', {});
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrappedCount >= 1);

    const dec2 = await govClient.request('POST', `/api/vault/artifacts/${createdVaultArtifactId}/decrypt`, {
      reason: 'Post-KEK rotation integrity verification',
    });
    assert.equal(dec2.status, 200);

    // Tamper ciphertext in store directly and verify 422 VAULT_TAMPER_DETECTED
    const stored = await adminClient.request('POST', '/api/vault/artifacts', {
      blueprintKey: 'crm_contacts',
      title: 'Tamper Probe',
      content: 'sensitive customer row data',
    });
    const probeId = stored.json.artifact.id;
    const rec = app.store.state.vault.artifacts.find((a) => a.id === probeId);
    rec.ciphertextB64 = Buffer.from('corrupted-bytes').toString('base64');

    const tampered = await govClient.request('POST', `/api/vault/artifacts/${probeId}/decrypt`, {
      reason: 'Tamper test probe',
    });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');
  });

  await t.test('19. Vault GDPR cryptographic shred permanently destroys staging artifact (410 ARTIFACT_SHREDDED)', async () => {
    const stored = await adminClient.request('POST', '/api/vault/artifacts', {
      blueprintKey: 'crm_contacts',
      title: 'Shred Target',
      content: 'customer pii payload',
    });
    const id = stored.json.artifact.id;
    const sh = await govClient.request('POST', `/api/vault/artifacts/${id}/shred`, { reason: 'GDPR Art 17 erasure' });
    assert.equal(sh.status, 200);
    assert.equal(sh.json.artifact.shredded, true);

    const after = await govClient.request('POST', `/api/vault/artifacts/${id}/decrypt`, { reason: 'Should fail' });
    assert.equal(after.status, 410);
    assert.equal(after.json.code, 'ARTIFACT_SHREDDED');
  });

  await t.test('20. Zero-Leakage Customer Import Portal rejects bad PIN (401) and strictly isolates internal notes & cross-tenant data', async () => {
    const pub = new ImportForgeClient({ baseUrl });
    const badPin = await pub.request('POST', '/api/portal/acme-crm-onboarding/unlock', { pin: '0000' });
    assert.equal(badPin.status, 401);

    const goodPin = await pub.request('POST', '/api/portal/acme-crm-onboarding/unlock', { pin: '5721' });
    assert.equal(goodPin.status, 200);
    const token = goodPin.json.token;

    const overview = await pub.request('GET', '/api/portal/acme-crm-onboarding/overview', null, {
      Authorization: `Bearer ${token}`,
    });
    assert.equal(overview.status, 200);
    const serialized = JSON.stringify(overview.json);
    assert.ok(!serialized.includes('INTERNAL_SQL_TARGET'));
    assert.ok(!serialized.includes('INTERNAL_OPS_TICKET'));
    assert.ok(!serialized.includes('cust_globex'));
    assert.ok(!serialized.includes('saas_invoices'));
  });

  await t.test('21. Customer Portal uploads CSV, commits IFCM1 receipt, and instant JTI revocation blocks access (401 TOKEN_REVOKED)', async () => {
    const pub = new ImportForgeClient({ baseUrl });
    const unlock = await pub.request('POST', '/api/portal/acme-crm-onboarding/unlock', { pin: '5721' });
    const { token, jti } = unlock.json;

    const up = await pub.request('POST', '/api/portal/acme-crm-onboarding/upload', {
      blueprintKey: 'crm_contacts',
      sourceFilename: 'portal_contacts.csv',
      content: 'Email,Name,Company\nportal@acme.example,Portal User,Acme Corp\n',
    }, { Authorization: `Bearer ${token}` });
    assert.equal(up.status, 201);

    const cmt = await pub.request('POST', `/api/portal/acme-crm-onboarding/sessions/${up.json.session.id}/commit`, {
      idempotencyKey: 'portal-commit-1',
    }, { Authorization: `Bearer ${token}` });
    assert.equal(cmt.status, 200);
    assert.equal(cmt.json.certificate.certType, 'IFCM1');

    // Revoke JTI
    const rev = await adminClient.request('POST', '/api/portals/revoke-jti', { jti, reason: 'Session sign-out' });
    assert.equal(rev.status, 200);

    const blocked = await pub.request('GET', '/api/portal/acme-crm-onboarding/overview', null, {
      Authorization: `Bearer ${token}`,
    });
    assert.equal(blocked.status, 401);
    assert.equal(blocked.json.code, 'TOKEN_REVOKED');
  });

  await t.test('22. 6-role RBAC enforcement isolates observer, app_runtime, onboarding_ops, import_engineer, and data_governance', async () => {
    const obsWrite = await obsClient.createBlueprint({ blueprintKey: 'nope', name: 'No', columns: [{ key: 'a', type: 'string' }] });
    assert.equal(obsWrite.status, 403);

    const appRotate = await appClient.request('POST', '/api/keys/signing/rotate', {});
    assert.equal(appRotate.status, 403);

    const opsRollback = await opsClient.rollbackCommit('cmt_fake', 'nope');
    assert.equal(opsRollback.status, 403);

    const engFreeze = await engClient.request('POST', '/api/workspace/freeze', { frozen: true });
    assert.equal(engFreeze.status, 403);

    const govKeys = await govClient.request('GET', '/api/keys');
    assert.equal(govKeys.status, 403);
  });

  await t.test('23. Domain-scoped and blueprint-scoped API keys enforce strict multi-domain boundaries (403 KEY_SCOPE_FORBIDDEN)', async () => {
    const scopedRes = await adminClient.request('POST', '/api/keys', {
      role: 'onboarding_ops',
      label: 'CRM Only Ops Key',
      allowedDomains: ['crm'],
      allowedBlueprints: ['crm_contacts'],
    });
    assert.equal(scopedRes.status, 201);
    const scopedClient = new ImportForgeClient({ baseUrl, apiKey: scopedRes.json.rawKey });

    const allowedBp = await scopedClient.request('GET', '/api/blueprints/crm_contacts');
    assert.equal(allowedBp.status, 200);

    const forbiddenBp = await scopedClient.request('GET', '/api/blueprints/saas_invoices');
    assert.equal(forbiddenBp.status, 403);
    assert.equal(forbiddenBp.json.code, 'KEY_SCOPE_FORBIDDEN');
  });

  await t.test('24. Dual-key zero-downtime Ed25519 JWKS rotation keeps old IFCM1 certs valid and detects tampered payloads', async () => {
    const rot = await adminClient.request('POST', '/api/keys/signing/rotate', {});
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);

    const jwks = (await adminClient.getJwks()).json;
    assert.equal(verifyCertificateOffline(seededCommitCert, jwks).valid, true);

    const tampered = { ...seededCommitCert, payload: { ...seededCommitCert.payload, committedRowCount: 999999 } };
    const tamperedRes = verifyCertificateOffline(tampered, jwks);
    assert.equal(tamperedRes.valid, false);
    assert.equal(tamperedRes.reason, 'PAYLOAD_MISMATCH');
  });

  await t.test('25. Hardened SSRF guard blocks metadata, IPv4-mapped IPv6, decimal/hex/octal numeric IPs, private IPs, creds & file://', async () => {
    const badUrls = [
      'http://169.254.169.254/latest/meta-data/',
      'http://[::ffff:169.254.169.254]/latest/meta-data/',
      'http://[::ffff:127.0.0.1]/hook',
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://0177.0.0.1/hook',
      'http://10.0.0.5/internal',
      'http://192.168.1.10/hook',
      'https://user:pass@hooks.example.com/cb',
      'file:///etc/passwd',
    ];
    for (const url of badUrls) {
      const res = await adminClient.request('POST', '/api/webhooks', { name: 'SSRF Probe', url });
      assert.equal(res.status, 400, `Expected SSRF block for ${url}`);
    }
  });

  await t.test('26. Real local webhook delivery, dual-secret HMAC rotation, middleware verification, and 1-click replay', async () => {
    const received = [];
    const sink = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const rawBody = Buffer.concat(chunks).toString('utf8');
        received.push({ headers: req.headers, rawBody });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"received":true}');
      });
    });
    await new Promise((resolve) => sink.listen(0, '127.0.0.1', resolve));
    const sinkPort = sink.address().port;

    try {
      const reg = await adminClient.request('POST', '/api/webhooks', {
        name: 'Local Sink',
        url: `http://127.0.0.1:${sinkPort}/events`,
        events: ['import.committed'],
      });
      assert.equal(reg.status, 201);
      const hookId = reg.json.webhook.id;
      const secret1 = reg.json.secret;

      const rot = await adminClient.request('POST', `/api/webhooks/${hookId}/rotate-secret`, {});
      assert.equal(rot.status, 200);
      const secret2 = rot.json.secret;

      const sess = await opsClient.createSession({
        blueprintKey: 'crm_contacts',
        customerId: 'cust_hook',
        customerName: 'Hook Co',
        content: 'email,full_name,company\nhook@co.io,Hook User,Hook Co\n',
      });
      await opsClient.commitSession(sess.json.session.id, { idempotencyKey: 'hook-commit-1' });

      assert.equal(received.length, 1);
      const sig = received[0].headers['x-importforge-signature'];
      assert.equal(verifyWebhookSignature(sig, received[0].rawBody, secret2).valid, true);
      assert.equal(verifyWebhookSignature(sig, received[0].rawBody, secret1).valid, true);

      // Verify Express webhook middleware
      const mw = importForgeWebhookMiddleware({ secret: secret2 });
      let nextCalled = false;
      mw({ headers: received[0].headers, rawBody: received[0].rawBody }, { setHeader() {}, end() {} }, () => {
        nextCalled = true;
      });
      assert.equal(nextCalled, true);

      // 1-Click Replay
      const hooksState = (await adminClient.request('GET', '/api/webhooks')).json;
      const dlvId = hooksState.deliveries[hooksState.deliveries.length - 1].id;
      const rep = await adminClient.request('POST', `/api/webhooks/deliveries/${dlvId}/replay`, {});
      assert.equal(rep.status, 200);
      assert.equal(received.length, 2);
    } finally {
      await new Promise((resolve) => sink.close(resolve));
    }
  });

  await t.test('27. Tamper-evident SHA-256 audit chain verifies intact state and catches entry tampering', async () => {
    const aud = await adminClient.request('GET', '/api/audit');
    assert.equal(aud.status, 200);
    assert.equal(aud.json.integrity.valid, true);

    const backupAction = app.store.state.auditLog[0].action;
    app.store.state.auditLog[0].action = 'TAMPERED_ACTION';
    const broken = app.store.verifyAuditChain();
    assert.equal(broken.valid, false);
    assert.equal(broken.reason, 'ENTRY_HASH_TAMPERED');
    app.store.state.auditLog[0].action = backupAction;
    assert.equal(app.store.verifyAuditChain().valid, true);
  });

  await t.test('28. Formula-safe CSV exports include raw wire-byte UTF-8 BOM (0xEF 0xBB 0xBF) and neutralize formula injection', async () => {
    await opsClient.createSession({
      blueprintKey: 'crm_contacts',
      customerId: 'cust_csv_inj',
      customerName: '=HYPERLINK("http://evil.test","Click")',
      content: 'email,full_name,company\ncsv@test.io,Safe Name,Safe Co\n',
    });

    const sessionsCsv = await adminClient.exportSessionsCsv();
    assert.equal(sessionsCsv.status, 200);
    assert.equal(sessionsCsv.buffer[0], 0xEF);
    assert.equal(sessionsCsv.buffer[1], 0xBB);
    assert.equal(sessionsCsv.buffer[2], 0xBF);
    assert.ok(sessionsCsv.text.includes('"\'=HYPERLINK('));

    const commitsCsv = await adminClient.exportCommitsCsv();
    assert.equal(commitsCsv.status, 200);
    assert.equal(commitsCsv.buffer[0], 0xEF);
    assert.equal(commitsCsv.buffer[1], 0xBB);
    assert.equal(commitsCsv.buffer[2], 0xBF);
  });

  await t.test('29. Printable A4 Governance Pack HTML escapes XSS payloads and Prometheus /metrics exposes gauges', async () => {
    await opsClient.createSession({
      blueprintKey: 'crm_contacts',
      customerId: 'cust_xss',
      customerName: '<script>alert("xss")</script>',
      content: 'email,full_name,company\nxss@test.io,Test User,Test Co\n',
    });
    const pack = await adminClient.request('GET', '/api/exports/governance-pack.html');
    assert.equal(pack.status, 200);
    assert.ok(!pack.text.includes('<script>alert("xss")</script>'));

    const metrics = await adminClient.request('GET', '/metrics');
    assert.equal(metrics.status, 200);
    assert.ok(metrics.text.includes('importforge_posture_score'));
    assert.ok(metrics.text.includes('importforge_committed_rows_total'));
  });

  await t.test('30. Live SSE stream delivers real-time session.uploaded event', async () => {
    const receivedChunk = await new Promise((resolve, reject) => {
      const req = http.get(`${baseUrl}/api/stream?apiKey=${encodeURIComponent(keys.admin)}`, (res) => {
        let buf = '';
        res.on('data', (chunk) => {
          buf += chunk.toString('utf8');
          if (buf.includes('event: session.uploaded')) {
            req.destroy();
            resolve(buf);
          }
        });
      });
      req.on('error', () => {});
      setTimeout(() => {
        opsClient.createSession({
          blueprintKey: 'crm_contacts',
          customerId: 'cust_sse',
          customerName: 'SSE Co',
          content: 'email,full_name,company\nsse@co.io,SSE User,SSE Co\n',
        }).catch(reject);
      }, 40);
      setTimeout(() => {
        req.destroy();
        reject(new Error('SSE timeout'));
      }, 3000);
    });
    assert.ok(receivedChunk.includes('event: session.uploaded'));
  });

  await t.test('31. Official SDK requireCleanImportSession Express middleware allows clean session and blocks failing with 409', async () => {
    const cleanSess = await opsClient.createSession({
      blueprintKey: 'crm_contacts',
      customerId: 'cust_mw1',
      customerName: 'MW Clean',
      content: 'email,full_name,company\nmw@clean.io,MW User,MW Co\n',
    });
    const dirtySess = await opsClient.createSession({
      blueprintKey: 'crm_contacts',
      customerId: 'cust_mw2',
      customerName: 'MW Dirty',
      content: 'email,full_name,company\nbad-email,MW User,MW Co\n',
    });

    const mw = requireCleanImportSession({ client: appClient, strictZeroQuarantine: true });

    let allowedNext = false;
    const okHeaders = {};
    await mw(
      { headers: { 'x-import-session-id': cleanSess.json.session.id } },
      { setHeader(k, v) { okHeaders[k] = v; }, end() {} },
      () => { allowedNext = true; }
    );
    assert.equal(allowedNext, true);
    assert.equal(okHeaders['X-ImportForge-Gate'], 'ALLOW');

    let blockedStatus = 0;
    await mw(
      { headers: { 'x-import-session-id': dirtySess.json.session.id } },
      { setHeader() {}, end() {}, set statusCode(v) { blockedStatus = v; } },
      () => { assert.fail('Should not call next on blocked session'); }
    );
    assert.equal(blockedStatus, 409);
  });

  await t.test('32. Official Async CLI executes lint-blueprint, auto-map, import-gate (exit 0/2), verify-cert, and status', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'importforge.js');
    const bpFile = path.join(tmpDir, 'bp.json');
    const csvFile = path.join(tmpDir, 'sample.csv');
    const certFile = path.join(tmpDir, 'cert.json');

    const bpObj = (await adminClient.request('GET', '/api/blueprints/crm_contacts')).json.blueprint;
    fs.writeFileSync(bpFile, JSON.stringify(bpObj, null, 2));
    fs.writeFileSync(csvFile, 'Work Emial,Name,Org\ncli@test.io,CLI User,CLI Corp\n');
    fs.writeFileSync(certFile, JSON.stringify(seededCommitCert, null, 2));

    const lintOut = await execFileAsync(process.execPath, [cliPath, 'lint-blueprint', bpFile]);
    assert.equal(JSON.parse(lintOut.stdout).valid, true);

    const mapOut = await execFileAsync(process.execPath, [cliPath, 'auto-map', '--blueprint', bpFile, '--file', csvFile]);
    assert.equal(JSON.parse(mapOut.stdout).mapping['Work Emial'], 'email');

    const statusOut = await execFileAsync(process.execPath, [cliPath, 'status', '--server', baseUrl]);
    assert.equal(JSON.parse(statusOut.stdout).status, 'ok');

    const certOut = await execFileAsync(process.execPath, [cliPath, 'verify-cert', certFile, '--jwks', `${baseUrl}/.well-known/jwks.json`]);
    assert.equal(JSON.parse(certOut.stdout).valid, true);

    const gateAllow = await execFileAsync(process.execPath, [
      cliPath, 'import-gate', '--blueprint', 'crm_contacts', '--server', baseUrl, '--api-key', keys.admin,
    ]);
    assert.equal(JSON.parse(gateAllow.stdout).decision, 'ALLOW');

    // Freeze blueprint -> CLI import-gate must exit with code 2
    await govClient.request('POST', '/api/blueprints/crm_contacts/freeze', { frozen: true, reason: 'CLI exit 2 check' });
    let exitCode = 0;
    try {
      await execFileAsync(process.execPath, [
        cliPath, 'import-gate', '--blueprint', 'crm_contacts', '--server', baseUrl, '--api-key', keys.admin,
      ]);
    } catch (err) {
      exitCode = err.code;
    }
    await govClient.request('POST', '/api/blueprints/crm_contacts/freeze', { frozen: false });
    assert.equal(exitCode, 2);
  });

  await t.test('33. Prototype-pollution defense strips __proto__/constructor/prototype across API ingestion', async () => {
    const rawJson = '{"blueprintKey":"crm_contacts","customerId":"cust_proto","__proto__":{"polluted":true},"rows":[{"email":"proto@test.io","full_name":"Proto","company":"Safe","constructor":{"prototype":{"hacked":1}}}]}';
    const res = await opsClient.request('POST', '/api/sessions', rawJson);
    assert.equal(res.status, 201);
    assert.equal(({}).polluted, undefined);
    assert.equal(({}).hacked, undefined);
  });

  await t.test('34. API key revocation immediately blocks subsequent requests with 401 INVALID_API_KEY', async () => {
    const gen = await adminClient.request('POST', '/api/keys', { role: 'observer', label: 'Temp Key' });
    const tempClient = new ImportForgeClient({ baseUrl, apiKey: gen.json.rawKey });
    assert.equal((await tempClient.listBlueprints()).status, 200);

    await adminClient.request('POST', `/api/keys/${gen.json.key.id}/revoke`, {});
    const after = await tempClient.listBlueprints();
    assert.equal(after.status, 401);
    assert.equal(after.json.code, 'INVALID_API_KEY');
  });

  await t.test('35. Strict CSP header & Static UI hygiene (zero inline scripts, inline handlers, inline styles, or innerHTML)', async () => {
    const home = await adminClient.request('GET', '/');
    assert.equal(home.status, 200);
    assert.equal(home.headers['content-security-policy'], STRICT_CSP);

    const portalHtml = fs.readFileSync(path.join(__dirname, '..', 'public', 'portal.html'), 'utf8');
    const indexHtml = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
    const appJs = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
    const portalJs = fs.readFileSync(path.join(__dirname, '..', 'public', 'portal.js'), 'utf8');

    for (const html of [indexHtml, portalHtml]) {
      assert.ok(!/<script(?![^>]*\bsrc=)/i.test(html), 'Found inline <script>');
      assert.ok(!/\son[a-z]+\s*=/i.test(html), 'Found inline event handler');
      assert.ok(!/\sstyle\s*=/i.test(html), 'Found inline style attribute');
    }
    for (const js of [appJs, portalJs]) {
      assert.ok(!/\.innerHTML\s*=/.test(js), 'Found unsafe innerHTML assignment');
    }
  });

  await t.test('36. 100% UI-to-API route parity and atomic JSON disk persistence reload', async () => {
    const appJs = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
    const serverJs = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiRoutes = [
      '/api/overview',
      '/api/blueprints',
      '/api/blueprints/lint',
      '/api/mapper/preview',
      '/api/sessions',
      '/api/commits',
      '/api/waivers',
      '/api/vault/artifacts',
      '/api/vault/rotate-kek',
      '/api/portals',
      '/api/webhooks',
      '/api/keys/signing/rotate',
      '/api/audit',
      '/api/radar/sweep',
      '/api/workspace/freeze',
      '/api/exports/sessions.csv',
      '/api/exports/commits.csv',
      '/api/exports/governance-pack.html',
    ];
    for (const route of uiRoutes) {
      assert.ok(appJs.includes(route), `UI missing route ${route}`);
      assert.ok(serverJs.includes(route), `Server missing route ${route}`);
    }

    // Reload from disk into fresh ImportForgeStore and verify persistence + audit chain
    const reloaded = new ImportForgeStore({ filePath: dataFile });
    assert.equal(reloaded.loadedFromDisk, true);
    assert.ok(reloaded.state.blueprints.length >= 4);
    assert.ok(reloaded.state.commits.length >= 3);
    assert.equal(reloaded.verifyAuditChain().valid, true);
  });
});
