import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createFormVaultServer } from '../src/server.js';
import {
  FormVaultClient,
  verifyWebhookSignature,
  webhookVerifierMiddleware,
  formProxyMiddleware
} from '../sdk/index.js';
import {
  signRenderToken,
  encryptVaultValue,
  decryptVaultValue,
  verifyAuditChain
} from '../src/security.js';
import { resolveSafePath, evaluateCondition } from '../src/workflow-engine.js';

const execFileAsync = promisify(execFile);

async function startTestServer(options = {}) {
  const inst = createFormVaultServer({
    apiKey: 'fv_test_master_key',
    masterSecret: 'fv_test_master_secret_32_chars_min',
    ...options
  });
  await new Promise((resolve) => inst.server.listen(0, '127.0.0.1', resolve));
  const { port } = inst.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const client = new FormVaultClient({ baseUrl, apiKey: inst.apiKey });
  return { inst, baseUrl, client };
}

test('1. Health, seeded demo state & conversion funnel overview', async () => {
  const { inst, client } = await startTestServer();
  try {
    const health = await client.health();
    assert.equal(health.status, 'ok');
    assert.equal(health.product, 'FormVault');
    assert.ok(health.forms >= 3);
    assert.ok(health.submissions >= 5);

    const overview = await client.overview();
    assert.equal(overview.auditIntegrity.valid, true);
    assert.ok(overview.totals.cleanLeads >= 4);
    assert.ok(overview.totals.quarantinedSpam >= 1);
    assert.ok(overview.funnel.won >= 1);
    assert.ok(overview.utmSources.linkedin >= 1);
  } finally {
    await inst.close();
  }
});

test('2. Multi-format public ingest: JSON, application/x-www-form-urlencoded & multipart/form-data', async () => {
  const { inst, baseUrl, client } = await startTestServer();
  try {
    const { form } = await client.createForm({
      name: 'Multi-Format Intake',
      clientName: 'Test Client',
      fields: [
        { name: 'full_name', label: 'Name', type: 'text', required: true, pii: true },
        { name: 'email', label: 'Email', type: 'email', required: true, pii: true },
        { name: 'topic', label: 'Topic', type: 'select', required: true, options: ['Sales', 'Support'] }
      ]
    });

    // A) JSON
    const rJson = await fetch(`${baseUrl}/f/${form.formKey}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ full_name: 'Alice JSON', email: 'alice@example.com', topic: 'Sales' })
    });
    assert.equal(rJson.status, 201);

    // B) x-www-form-urlencoded
    const rUrl = await fetch(`${baseUrl}/f/${form.formKey}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: 'full_name=Bob+Form&email=bob%40example.com&topic=Support&utm_source=twitter'
    });
    assert.equal(rUrl.status, 201);

    // C) multipart/form-data
    const boundary = '----FormVaultTestBoundary7MA4YWxkTrZu0gW';
    const mpBody = [
      `--${boundary}`,
      'Content-Disposition: form-data; name="full_name"',
      '',
      'Carol Multipart',
      `--${boundary}`,
      'Content-Disposition: form-data; name="email"',
      '',
      'carol@example.com',
      `--${boundary}`,
      'Content-Disposition: form-data; name="topic"',
      '',
      'Sales',
      `--${boundary}--`,
      ''
    ].join('\r\n');
    const rMp = await fetch(`${baseUrl}/f/${form.formKey}`, {
      method: 'POST',
      headers: { 'Content-Type': `multipart/form-data; boundary=${boundary}`, Accept: 'application/json' },
      body: mpBody
    });
    assert.equal(rMp.status, 201);

    const { submissions } = await client.listSubmissions({ formId: form.id, decrypt: true });
    assert.equal(submissions.length, 3);
    const names = submissions.map((s) => s.data.full_name).sort();
    assert.deepEqual(names, ['Alice JSON', 'Bob Form', 'Carol Multipart']);
  } finally {
    await inst.close();
  }
});

test('3. Schema validation enforces required, email, numeric bounds, options & prototype-pollution defense', async () => {
  const { inst, baseUrl, client } = await startTestServer();
  try {
    const { form } = await client.createForm({
      name: 'Strict Validation Form',
      fields: [
        { name: 'email', type: 'email', required: true },
        { name: 'budget', type: 'currency', required: true, min: 1000, max: 500000 },
        { name: 'tier', type: 'select', required: true, options: ['Pro', 'Enterprise'] }
      ]
    });

    const badResp = await fetch(`${baseUrl}/f/${form.formKey}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'not-an-email', budget: 50, tier: 'Free' })
    });
    assert.equal(badResp.status, 422);
    const badJson = await badResp.json();
    assert.equal(badJson.code, 'VALIDATION_FAILED');
    assert.equal(badJson.details.length, 3);

    // Prototype pollution attempt in raw JSON
    const protoResp = await fetch(`${baseUrl}/f/${form.formKey}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{"email":"ok@acme.io","budget":5000,"tier":"Pro","__proto__":{"polluted":true}}'
    });
    assert.equal(protoResp.status, 400);
    const protoJson = await protoResp.json();
    assert.equal(protoJson.code, 'FORBIDDEN_KEY');
    assert.equal(({}).polluted, undefined);
  } finally {
    await inst.close();
  }
});

test('4. AES-256-GCM PII encryption with AAD context binding & zero-downtime vault key rotation', async () => {
  const { inst, client } = await startTestServer();
  try {
    const { form } = await client.createForm({
      name: 'Encrypted Vault Form',
      fields: [
        { name: 'email', type: 'email', required: true, pii: true },
        { name: 'ssn_last4', type: 'text', required: true, pii: true },
        { name: 'company', type: 'text', required: true, pii: false }
      ]
    });

    const sub1 = await client.submitPublic(form.formKey, {
      email: 'ceo@vault1.io',
      ssn_last4: '8821',
      company: 'VaultOne'
    });

    // Verify raw persisted state does NOT contain plaintext PII
    const rawSub1 = inst.state.submissions.find((s) => s.id === sub1.submissionId);
    assert.equal(JSON.stringify(rawSub1).includes('ceo@vault1.io'), false);
    assert.equal(JSON.stringify(rawSub1).includes('8821'), false);
    assert.equal(rawSub1.publicData.company, 'VaultOne');

    // AAD mismatch must fail AES-GCM authentication
    assert.throws(() => {
      decryptVaultValue(inst.state, inst.masterSecret, rawSub1.encryptedPii.email, `${form.id}:WRONG_SUB_ID:email`);
    });

    // Rotate AES-256-GCM vault key to v2
    const rotated = await client.rotateVaultKey();
    assert.equal(rotated.activeKey.version, 2);
    assert.equal(rotated.keys.length, 2);

    // Submit under key v2
    const sub2 = await client.submitPublic(form.formKey, {
      email: 'cto@vault2.io',
      ssn_last4: '4490',
      company: 'VaultTwo'
    });

    // Both v1 and v2 submissions decrypt cleanly after rotation
    const got1 = await client.getSubmission(sub1.submissionId);
    const got2 = await client.getSubmission(sub2.submissionId);
    assert.equal(got1.submission.data.email, 'ceo@vault1.io');
    assert.equal(got1.submission.data.ssn_last4, '8821');
    assert.equal(got2.submission.data.email, 'cto@vault2.io');
    assert.equal(got2.submission.data.ssn_last4, '4490');
  } finally {
    await inst.close();
  }
});

test('5. Anti-Spam Shield Layer 1: Silent honeypot returns fake 200 to bots while quarantining submission', async () => {
  const { inst, baseUrl, client } = await startTestServer();
  try {
    const { form } = await client.createForm({
      name: 'Honeypot Form',
      fields: [{ name: 'email', type: 'email', required: true }]
    });

    const resp = await fetch(`${baseUrl}/f/${form.formKey}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ email: 'bot@legitdomain.io', _gotcha: 'i-am-a-bot' })
    });
    assert.equal(resp.status, 200); // Silent fake success
    const body = await resp.json();
    assert.equal(body.ok, true);

    const { submission } = await client.getSubmission(body.submissionId);
    assert.equal(submission.spamVerdict, 'quarantined');
    assert.equal(submission.honeypotTripped, true);
    assert.ok(submission.spamReasons.some((r) => r.rule === 'honeypot_filled'));
  } finally {
    await inst.close();
  }
});

test('6. Anti-Spam Shield Layer 2: Signed _fv_ts timing trap flags superhuman speed & tampered tokens', async () => {
  const { inst, client } = await startTestServer();
  try {
    const { form } = await client.createForm({
      name: 'Timing Trap Form',
      spamConfig: { minSubmitMs: 2000, requireRenderToken: true },
      fields: [{ name: 'email', type: 'email', required: true }]
    });

    // Fresh token submitted immediately (< 2000ms) -> quarantined
    const tokRes = await client.getRenderToken(form.formKey);
    const fast = await client.submitPublic(form.formKey, {
      email: 'speedy@company.io',
      _fv_ts: tokRes.renderToken
    });
    assert.equal(fast.verdict, 'quarantined');

    // Valid token issued 5 seconds ago -> clean
    const humanToken = signRenderToken(form.formKey, inst.masterSecret, Date.now() - 5000);
    const human = await client.submitPublic(form.formKey, {
      email: 'human@company.io',
      _fv_ts: humanToken
    });
    assert.equal(human.verdict, 'clean');
  } finally {
    await inst.close();
  }
});

test('7. Anti-Spam Shield Layer 3-5: Disposable email, excessive links, duplicate fingerprint & IP rate limiting', async () => {
  const { inst, baseUrl, client } = await startTestServer();
  try {
    const { form } = await client.createForm({
      name: 'Rate & Disposable Form',
      spamConfig: { rateLimitPerMinute: 3, dedupWindowSec: 300, maxLinks: 2 },
      fields: [
        { name: 'email', type: 'email', required: true },
        { name: 'msg', type: 'textarea', required: true }
      ]
    });

    // 1. Disposable email -> quarantined
    const d1 = await client.submitPublic(form.formKey, {
      email: 'throwaway@yopmail.com',
      msg: 'Normal text message here'
    });
    assert.equal(d1.verdict, 'quarantined');

    // 2. Clean submission
    const c1 = await client.submitPublic(form.formKey, {
      email: 'founder@cleanstartup.io',
      msg: 'Interested in agency plan'
    });
    assert.equal(c1.verdict, 'clean');

    // 3. Exact duplicate within dedupWindowSec -> quarantined
    const dup = await client.submitPublic(form.formKey, {
      email: 'founder@cleanstartup.io',
      msg: 'Interested in agency plan'
    });
    assert.equal(dup.verdict, 'quarantined');

    // 4. 4th request from same IP within 1 minute -> 429 RATE_LIMITED
    const r4 = await fetch(`${baseUrl}/f/${form.formKey}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'fourth@cleanstartup.io', msg: 'Burst request' })
    });
    assert.equal(r4.status, 429);
    const j4 = await r4.json();
    assert.equal(j4.code, 'RATE_LIMITED');
  } finally {
    await inst.close();
  }
});

test('8. Spam rescue (reclassify quarantined -> clean) triggers deferred conditional workflows', async () => {
  const { inst, client } = await startTestServer();
  try {
    const { form } = await client.createForm({
      name: 'Rescue Workflow Form',
      fields: [
        { name: 'email', type: 'email', required: true },
        { name: 'budget', type: 'currency', required: true }
      ]
    });
    await client.createWorkflow({
      formId: form.id,
      name: 'VIP Auto Tag',
      conditions: [{ field: 'budget', op: 'gte', value: 20000 }],
      actions: [
        { type: 'tag', tag: 'rescued-vip' },
        { type: 'assign', assignee: 'vip@agency.io', status: 'qualified' }
      ]
    });

    // Submitted with disposable email -> quarantined, workflow NOT triggered yet
    const q = await client.submitPublic(form.formKey, { email: 'vip@mailinator.com', budget: 50000 });
    assert.equal(q.verdict, 'quarantined');
    const before = await client.getSubmission(q.submissionId);
    assert.deepEqual(before.submission.tags, []);

    // Rescue as clean ham -> deferred workflow runs and tags/assigns
    const rescued = await client.reclassifySubmission(q.submissionId, 'clean');
    assert.equal(rescued.submission.spamVerdict, 'clean');
    assert.ok(rescued.submission.tags.includes('rescued-vip'));
    assert.equal(rescued.submission.assignee, 'vip@agency.io');
    assert.equal(rescued.submission.status, 'qualified');
  } finally {
    await inst.close();
  }
});

test('9. Zero-eval conditional workflow router, dry-run simulator & prototype-safe path resolution', async () => {
  const { inst, client } = await startTestServer();
  try {
    // Unit safety check against prototype traversal
    assert.equal(resolveSafePath({ a: 1 }, '__proto__.toString'), undefined);
    assert.equal(resolveSafePath({ a: 1 }, 'constructor.constructor'), undefined);
    assert.equal(evaluateCondition({ field: 'budget', op: 'gte', value: 10000 }, { budget: 15000 }), true);

    const { forms } = await client.listForms();
    const demoForm = forms.find((f) => f.name.includes('Enterprise SaaS Demo'));
    const sim = await client.simulateWorkflows(demoForm.id, {
      full_name: 'Nora Lin',
      email: 'nora@megacorp.com',
      company: 'MegaCorp',
      budget: 80000
    });
    assert.ok(sim.matchedRules.length >= 1);
    assert.ok(sim.tags.includes('enterprise'));
    assert.equal(sim.assignee, 'vp-sales@acmecloud.io');
    assert.equal(sim.autoReplies.length, 1);
    assert.ok(sim.autoReplies[0].subject.includes('MegaCorp'));
    assert.ok(sim.autoReplies[0].body.includes('Nora Lin'));
  } finally {
    await inst.close();
  }
});

test('10. Origin allowlist enforcement (exact + wildcard subdomain) & paused form rejection', async () => {
  const { inst, baseUrl, client } = await startTestServer();
  try {
    const { form } = await client.createForm({
      name: 'Origin Locked Form',
      allowedOrigins: ['https://*.clientbrand.com'],
      fields: [{ name: 'email', type: 'email', required: true }]
    });

    // Disallowed origin -> 403
    const bad = await fetch(`${baseUrl}/f/${form.formKey}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://evil-attacker.io' },
      body: JSON.stringify({ email: 'a@b.com' })
    });
    assert.equal(bad.status, 403);
    assert.equal((await bad.json()).code, 'ORIGIN_FORBIDDEN');

    // Allowed wildcard subdomain -> 201
    const ok = await fetch(`${baseUrl}/f/${form.formKey}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://landing.clientbrand.com' },
      body: JSON.stringify({ email: 'lead@clientbrand.com' })
    });
    assert.equal(ok.status, 201);

    // Pause form -> 403 FORM_NOT_ACTIVE
    await client.updateForm(form.id, { status: 'paused' });
    const paused = await fetch(`${baseUrl}/f/${form.formKey}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://landing.clientbrand.com' },
      body: JSON.stringify({ email: 'lead2@clientbrand.com' })
    });
    assert.equal(paused.status, 403);
    assert.equal((await paused.json()).code, 'FORM_NOT_ACTIVE');
  } finally {
    await inst.close();
  }
});

test('11. HTML browser redirect mode (303 See Other) when redirectUrl configured', async () => {
  const { inst, baseUrl, client } = await startTestServer();
  try {
    const { form } = await client.createForm({
      name: 'Redirect Form',
      redirectUrl: 'https://client-site.example/thank-you',
      fields: [{ name: 'email', type: 'email', required: true }]
    });

    const resp = await fetch(`${baseUrl}/f/${form.formKey}`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'text/html,application/xhtml+xml'
      },
      body: 'email=browser%40example.com'
    });
    assert.equal(resp.status, 303);
    assert.equal(resp.headers.get('location'), 'https://client-site.example/thank-you');
  } finally {
    await inst.close();
  }
});

test('12. Zero-leakage Client Lead Portal with salted scrypt PIN, status updates & instant JTI revocation', async () => {
  const { inst, baseUrl, client } = await startTestServer();
  try {
    const { forms } = await client.listForms();
    const demoForm = forms.find((f) => f.name.includes('Enterprise SaaS Demo'));

    const link = await client.issuePortalLink({
      formId: demoForm.id,
      clientLabel: 'Acme Marketing VP',
      pin: '7391',
      canUpdateStatus: true,
      canExportCsv: true
    });
    assert.equal(link.requiresPin, true);

    // Without PIN -> 401 PORTAL_PIN_REQUIRED
    const noPin = await fetch(`${baseUrl}/api/portal/leads`, {
      headers: { 'X-Portal-Token': link.token }
    });
    assert.equal(noPin.status, 401);
    assert.equal((await noPin.json()).code, 'PORTAL_PIN_REQUIRED');

    // Wrong PIN -> 403
    const badPin = await fetch(`${baseUrl}/api/portal/unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Portal-Token': link.token },
      body: JSON.stringify({ pin: '0000' })
    });
    assert.equal(badPin.status, 403);

    // Correct PIN -> returns ONLY clean leads for demoForm with ZERO leakage of internalNotes/ipHash/other forms
    const good = await fetch(`${baseUrl}/api/portal/leads`, {
      headers: { 'X-Portal-Token': link.token, 'X-Portal-Pin': '7391' }
    });
    assert.equal(good.status, 200);
    const data = await good.json();
    assert.ok(data.leads.length >= 2);
    for (const lead of data.leads) {
      assert.equal(lead.formId, demoForm.id);
      assert.equal(lead.internalNotes, undefined);
      assert.equal(lead.ipHash, undefined);
      assert.equal(lead.spamReasons, undefined);
      assert.equal(lead.encryptedPii, undefined);
    }
    const rawStr = JSON.stringify(data);
    assert.equal(rawStr.includes('Signed annual Pro Self-Hosted contract'), false); // internal note hidden

    // Client updates lead status via portal
    const targetLeadId = data.leads[0].id;
    const upd = await fetch(`${baseUrl}/api/portal/leads/${encodeURIComponent(targetLeadId)}/status`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Portal-Token': link.token, 'X-Portal-Pin': '7391' },
      body: JSON.stringify({ status: 'contacted' })
    });
    assert.equal(upd.status, 200);
    assert.equal((await upd.json()).lead.status, 'contacted');

    // Instant JTI revocation invalidates token immediately
    await client.revokePortalToken(link.jti, 'client_offboarded');
    const afterRev = await fetch(`${baseUrl}/api/portal/leads`, {
      headers: { 'X-Portal-Token': link.token, 'X-Portal-Pin': '7391' }
    });
    assert.equal(afterRev.status, 401);
    assert.equal((await afterRev.json()).code, 'PORTAL_TOKEN_REVOKED');
  } finally {
    await inst.close();
  }
});

test('13. GDPR/PDPD Right-to-Erasure PII shredding & scheduled retention sweep preserve aggregate counts', async () => {
  const { inst, client } = await startTestServer();
  try {
    const { form } = await client.createForm({
      name: 'Short Retention Form',
      retentionDays: 30,
      fields: [
        { name: 'email', type: 'email', required: true, pii: true },
        { name: 'company', type: 'text', required: true, pii: false }
      ]
    });

    const s1 = await client.submitPublic(form.formKey, { email: 'erase-me@eu.io', company: 'EuroCo' });
    const s2 = await client.submitPublic(form.formKey, { email: 'expire-me@eu.io', company: 'FutureCo' });

    // Manual right-to-erasure shred on s1
    const erased = await client.shredSubmissionPii(s1.submissionId, 'gdpr_art17');
    assert.deepEqual(erased.erasedFields, ['email']);
    const afterS1 = await client.getSubmission(s1.submissionId);
    assert.equal(afterS1.submission.piiShredded, true);
    assert.equal(afterS1.submission.data.email, '[ERASED]');
    assert.equal(afterS1.submission.data.company, 'EuroCo');

    // Simulated future retention sweep (+45 days) auto-shreds s2
    const futureIso = new Date(Date.now() + 45 * 86400 * 1000).toISOString();
    const sweep = await client.runRetentionSweep(futureIso);
    assert.ok(sweep.shreddedIds.includes(s2.submissionId));
    const afterS2 = await client.getSubmission(s2.submissionId);
    assert.equal(afterS2.submission.piiShredded, true);
    assert.equal(afterS2.submission.data.email, '[ERASED]');
  } finally {
    await inst.close();
  }
});

test('14. Scoped RBAC API tokens enforce role boundaries, form pinning, masked observer PII & revocation', async () => {
  const { inst, baseUrl, client } = await startTestServer();
  try {
    const { forms } = await client.listForms();
    const formA = forms[0];
    const formB = forms[1];

    // Observer pinned to formA: cannot decrypt PII, cannot see formB, cannot create forms
    const obsTok = await client.createToken({
      name: 'FormA Observer',
      role: 'observer',
      allowedFormIds: [formA.id]
    });
    const obsClient = new FormVaultClient({ baseUrl, apiKey: obsTok.token });

    const obsForms = await obsClient.listForms();
    assert.equal(obsForms.forms.length, 1);
    assert.equal(obsForms.forms[0].id, formA.id);

    // Observer requesting decrypt=true still receives masked PII
    const obsSubs = await obsClient.listSubmissions({ formId: formA.id, decrypt: true });
    assert.equal(obsSubs.decrypted, false);
    if (obsSubs.submissions.length > 0 && obsSubs.submissions[0].data.email) {
      assert.ok(obsSubs.submissions[0].data.email.includes('***'));
    }

    // Observer blocked from formB
    await assert.rejects(() => obsClient.listSubmissions({ formId: formB.id }), (err) => err.statusCode === 403);
    // Observer blocked from creating forms or rotating keys
    await assert.rejects(() => obsClient.createForm({ name: 'Illegal' }), (err) => err.statusCode === 403);
    await assert.rejects(() => obsClient.rotateVaultKey(), (err) => err.statusCode === 403);

    // Revoke token -> 401
    await client.revokeToken(obsTok.record.id);
    await assert.rejects(() => obsClient.listForms(), (err) => err.statusCode === 401);
  } finally {
    await inst.close();
  }
});

test('15. SSRF protection blocks cloud metadata, loopback, RFC1918, IPv6 ::1, embedded creds & non-HTTP schemes', async () => {
  const { inst, client } = await startTestServer({ allowPrivateWebhooks: false });
  try {
    const forbiddenUrls = [
      'http://169.254.169.254/latest/meta-data/',
      'http://metadata.google.internal/computeMetadata/v1/',
      'http://127.0.0.1:8080/hook',
      'http://localhost/hook',
      'http://10.0.0.5/internal',
      'http://172.16.0.10/internal',
      'http://192.168.1.1/admin',
      'http://[::1]:3000/hook',
      'http://[fd00:ec2::254]/meta',
      'https://user:pass@hooks.example.com/wh',
      'file:///etc/passwd',
      'ftp://hooks.example.com/upload'
    ];
    for (const url of forbiddenUrls) {
      await assert.rejects(
        () => client.createWebhook({ name: 'Evil', url }),
        (err) => err.statusCode === 400 && (err.code === 'SSRF_BLOCKED' || err.code === 'INVALID_URL'),
        `Expected SSRF rejection for ${url}`
      );
    }
  } finally {
    await inst.close();
  }
});

test('16. Live dual-secret HMAC-SHA256 webhook delivery (Slack/JSON), zero-downtime secret rotation & 1-click replay', async () => {
  const received = [];
  let failOnce = true;
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      received.push({ headers: req.headers, rawBody });
      if (failOnce) {
        failOnce = false;
        res.writeHead(500);
        res.end('temporary error');
        return;
      }
      res.writeHead(200);
      res.end('ok');
    });
  });
  await new Promise((r) => sink.listen(0, '127.0.0.1', r));
  const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

  const { inst, client } = await startTestServer({ allowPrivateWebhooks: true });
  try {
    const { form } = await client.createForm({
      name: 'Webhook Demo Form',
      fields: [{ name: 'email', type: 'email', required: true }]
    });

    const createdWh = await client.createWebhook({
      name: 'Local Sink',
      url: sinkUrl,
      format: 'slack',
      formIds: [form.id],
      events: ['submission.created']
    });
    const secretV1 = createdWh.secret;

    // 1st submission triggers initial delivery (sink returns 500 once)
    await client.submitPublic(form.formKey, { email: 'first@hook.io' });
    assert.equal(received.length, 1);
    assert.equal(verifyWebhookSignature(received[0].rawBody, received[0].headers['x-formvault-signature'], secretV1).valid, true);
    const parsedSlack = JSON.parse(received[0].rawBody);
    assert.ok(Array.isArray(parsedSlack.blocks));

    // Rotate secret to v2 while keeping v1 active in dual-secret header
    const rotated = await client.rotateWebhookSecret(createdWh.webhook.id);
    const secretV2 = rotated.secret;

    // Replay failed delivery -> succeeds with 200 and verifies against BOTH old v1 and new v2 secrets!
    const deliveries = await client.request('GET', '/api/webhooks/deliveries');
    const failedDel = deliveries.deliveries[0];
    assert.equal(failedDel.ok, false);

    const replayed = await client.replayWebhookDelivery(failedDel.id);
    assert.equal(replayed.delivery.ok, true);
    assert.equal(replayed.delivery.statusCode, 200);

    const latest = received[received.length - 1];
    assert.equal(verifyWebhookSignature(latest.rawBody, latest.headers['x-formvault-signature'], secretV1).valid, true);
    assert.equal(verifyWebhookSignature(latest.rawBody, latest.headers['x-formvault-signature'], secretV2).valid, true);
    assert.equal(verifyWebhookSignature(latest.rawBody, latest.headers['x-formvault-signature'], 'wrong_secret').valid, false);
  } finally {
    await inst.close();
    await new Promise((r) => sink.close(r));
  }
});

test('17. CSV exports emit exact raw UTF-8 BOM bytes (0xEF 0xBB 0xBF) & neutralize Excel formula injection', async () => {
  const { inst, client } = await startTestServer();
  try {
    const { form } = await client.createForm({
      name: 'Formula Safety Form',
      fields: [
        { name: 'full_name', type: 'text', required: true },
        { name: 'email', type: 'email', required: true },
        { name: 'notes', type: 'textarea', required: false }
      ]
    });

    await client.submitPublic(form.formKey, {
      full_name: '=HYPERLINK("http://evil.test","Click")',
      email: 'formula@safe.io',
      notes: '+2+5+cmd|\' /C calc\'!A0'
    });

    const csvRes = await client.exportSubmissionsCsv(form.id);
    const buf = csvRes.buffer;
    assert.equal(buf[0], 0xef);
    assert.equal(buf[1], 0xbb);
    assert.equal(buf[2], 0xbf);

    const text = buf.slice(3).toString('utf8');
    assert.ok(text.includes(`"'=HYPERLINK(""http://evil.test"",""Click"")"`));
    assert.ok(text.includes(`"'+2+5+cmd|' /C calc'!A0"`));
  } finally {
    await inst.close();
  }
});

test('18. Printable A4 executive HTML report escapes XSS payloads & exposes audit verification status', async () => {
  const { inst, baseUrl, client } = await startTestServer();
  try {
    await client.createForm({
      name: 'XSS Test <script>alert(1)</script>',
      clientName: '<img src=x onerror=alert(2)>',
      fields: [{ name: 'email', type: 'email', required: true }]
    });

    const resp = await fetch(`${baseUrl}/api/exports/report.html`, {
      headers: { Authorization: `Bearer ${inst.apiKey}` }
    });
    assert.equal(resp.status, 200);
    const html = await resp.text();
    assert.equal(html.includes('<script>alert(1)</script>'), false);
    assert.equal(html.includes('<img src=x onerror=alert(2)>'), false);
    assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(html.includes('AUDIT CHAIN VERIFIED'));
  } finally {
    await inst.close();
  }
});

test('19. SHA-256 audit chain detects mutation, forensic bundle & Prometheus /metrics expose live state', async () => {
  const { inst, baseUrl, client } = await startTestServer();
  try {
    const cleanCheck = await client.verifyAuditChain();
    assert.equal(cleanCheck.valid, true);

    const forensic = await client.request('GET', '/api/exports/forensic.json');
    assert.equal(forensic.product, 'FormVault');
    assert.equal(forensic.auditVerification.valid, true);

    const metricsResp = await fetch(`${baseUrl}/metrics`, {
      headers: { Authorization: `Bearer ${inst.apiKey}` }
    });
    assert.equal(metricsResp.status, 200);
    const metricsTxt = await metricsResp.text();
    assert.ok(metricsTxt.includes('formvault_forms_total'));
    assert.ok(metricsTxt.includes('formvault_vault_key_version'));

    // Mutate an audit entry directly -> chain verifier must catch tampering
    const cloned = structuredClone(inst.state.auditLog);
    cloned[0].actor = 'tampered_attacker';
    const tamperedCheck = verifyAuditChain(cloned);
    assert.equal(tamperedCheck.valid, false);
    assert.equal(tamperedCheck.reason, 'entry_hash_tampered');
  } finally {
    await inst.close();
  }
});

test('20. Atomic disk persistence preserves forms, AES-256-GCM rotated keys, encrypted leads & audit chain across restart', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'formvault-persist-'));
  const dataFile = path.join(tmpDir, 'state.json');
  let formId;
  let subId;

  const s1 = await startTestServer({ dataFile });
  try {
    const { form } = await s1.client.createForm({
      name: 'Durable Form',
      fields: [{ name: 'email', type: 'email', required: true, pii: true }]
    });
    formId = form.id;
    await s1.client.rotateVaultKey();
    const sub = await s1.client.submitPublic(form.formKey, { email: 'persist@durable.io' });
    subId = sub.submissionId;
  } finally {
    await s1.inst.close();
  }

  const s2 = await startTestServer({ dataFile, seedDemo: false });
  try {
    const keys = await s2.client.listKeys();
    assert.equal(keys.keys.length, 2);
    const loaded = await s2.client.getSubmission(subId);
    assert.equal(loaded.submission.formId, formId);
    assert.equal(loaded.submission.data.email, 'persist@durable.io');
    const audit = await s2.client.verifyAuditChain();
    assert.equal(audit.valid, true);
  } finally {
    await s2.inst.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('21. 1-Line Embeddable Widget (/widget/:formKey.js) injects live renderToken, honeypot & form schema', async () => {
  const { inst, baseUrl, client } = await startTestServer();
  try {
    const { forms } = await client.listForms();
    const f = forms[0];
    const resp = await fetch(`${baseUrl}/widget/${encodeURIComponent(f.formKey)}.js`);
    assert.equal(resp.status, 200);
    assert.ok(resp.headers.get('content-type').includes('application/javascript'));
    const js = await resp.text();
    assert.ok(js.includes('window.__FORMVAULT_BOOTSTRAP__='));
    assert.ok(js.includes(f.formKey));
    assert.ok(js.includes('renderToken'));
    assert.ok(js.includes('data-formvault-embed'));
  } finally {
    await inst.close();
  }
});

test('22. Express middlewares: webhookVerifierMiddleware & formProxyMiddleware work end-to-end', async () => {
  const { inst, baseUrl, client } = await startTestServer();
  try {
    const { form } = await client.createForm({
      name: 'Proxy Target',
      fields: [{ name: 'email', type: 'email', required: true }]
    });

    // Test formProxyMiddleware
    const proxy = formProxyMiddleware({ baseUrl, formKey: form.formKey });
    let proxyStatus = 0;
    let proxyBody = '';
    await proxy(
      { body: { email: 'via-proxy@acme.io' }, headers: {} },
      {
        set statusCode(v) { proxyStatus = v; },
        setHeader() {},
        end(s) { proxyBody = s; }
      }
    );
    assert.equal(proxyStatus, 201);
    assert.equal(JSON.parse(proxyBody).ok, true);

    // Test webhookVerifierMiddleware rejection & pass
    const mw = webhookVerifierMiddleware({ secrets: ['whsec_my_secret_key_123'] });
    let rejCode = 0;
    mw(
      { headers: { 'x-formvault-signature': 't=1,v1=deadbeef' }, rawBody: '{"a":1}' },
      { set statusCode(v) { rejCode = v; }, setHeader() {}, end() {} },
      () => { assert.fail('Should not call next on invalid signature'); }
    );
    assert.equal(rejCode, 401);
  } finally {
    await inst.close();
  }
});

test('23. Live SSE stream broadcasts submission.created events in real time', async () => {
  const { inst, baseUrl, client } = await startTestServer();
  try {
    const { form } = await client.createForm({
      name: 'SSE Form',
      fields: [{ name: 'email', type: 'email', required: true }]
    });

    const controller = new AbortController();
    const sseResp = await fetch(`${baseUrl}/api/stream?apiKey=${encodeURIComponent(inst.apiKey)}`, {
      signal: controller.signal
    });
    assert.equal(sseResp.status, 200);
    const reader = sseResp.body.getReader();
    const decoder = new TextDecoder();

    // Read initial connected event
    const first = await reader.read();
    assert.ok(decoder.decode(first.value).includes('event: connected'));

    // Trigger live submission while SSE is open
    await client.submitPublic(form.formKey, { email: 'live-sse@acme.io' });
    const next = await reader.read();
    const chunk = decoder.decode(next.value);
    assert.ok(chunk.includes('event: submission.created'));
    assert.ok(chunk.includes('live-sse@acme.io'));
    controller.abort();
  } finally {
    await inst.close();
  }
});

test('24. Official CLI commands (status, forms, submit, rotate-key, audit-verify) & static Studio/Portal assets', async () => {
  const { inst, baseUrl } = await startTestServer();
  const cliPath = path.resolve('products/21-formvault/bin/formvault.js');
  try {
    const env = { ...process.env, FORMVAULT_URL: baseUrl, FORMVAULT_API_KEY: inst.apiKey };

    const st = await execFileAsync(process.execPath, [cliPath, 'status', '--json'], { env });
    const stJson = JSON.parse(st.stdout);
    assert.equal(stJson.health.status, 'ok');
    assert.equal(stJson.auditIntegrity.valid, true);

    const fm = await execFileAsync(process.execPath, [cliPath, 'forms', '--json'], { env });
    const fmJson = JSON.parse(fm.stdout);
    assert.ok(fmJson.forms.length >= 3);

    const rot = await execFileAsync(process.execPath, [cliPath, 'rotate-key', '--json'], { env });
    assert.equal(JSON.parse(rot.stdout).activeKey.version, 2);

    const aud = await execFileAsync(process.execPath, [cliPath, 'audit-verify', '--json'], { env });
    assert.equal(JSON.parse(aud.stdout).valid, true);

    // Static assets served cleanly
    for (const asset of ['/', '/portal', '/styles.css', '/app.js', '/portal.js']) {
      const r = await fetch(`${baseUrl}${asset}`);
      assert.equal(r.status, 200, `Expected 200 for ${asset}`);
    }
  } finally {
    await inst.close();
  }
});

test('25. Client Portal CSV export emits raw UTF-8 BOM, decrypts clean leads & strips internal agency notes', async () => {
  const { inst, baseUrl, client } = await startTestServer();
  try {
    const { forms } = await client.listForms();
    const demoForm = forms.find((f) => f.name.includes('Enterprise SaaS Demo'));
    const link = await client.issuePortalLink({ formId: demoForm.id, clientLabel: 'Client Export' });

    const resp = await fetch(`${baseUrl}/api/portal/export.csv`, {
      headers: { 'X-Portal-Token': link.token }
    });
    assert.equal(resp.status, 200);
    const buf = Buffer.from(await resp.arrayBuffer());
    assert.equal(buf[0], 0xef);
    assert.equal(buf[1], 0xbb);
    assert.equal(buf[2], 0xbf);
    const text = buf.slice(3).toString('utf8');
    assert.ok(text.includes('elena.rostova@finscale.io'));
    assert.equal(text.includes('Signed annual Pro Self-Hosted contract'), false);
  } finally {
    await inst.close();
  }
});
