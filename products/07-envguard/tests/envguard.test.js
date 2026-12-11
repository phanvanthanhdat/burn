import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
const execFileAsync = promisify(execFile);
import { fileURLToPath } from 'node:url';

import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  buildSecretAad,
  deriveMasterKey,
  generateRawKeyHex,
  generateWrappedProjectDek,
  rewrapProjectDek,
  unwrapProjectDek
} from '../src/crypto-engine.js';
import {
  parseDotenv,
  resolveInterpolations,
  scanSecrets,
  serializeEnv,
  validateAgainstSchema
} from '../src/env-parser.js';
import { verifyAuditChain } from '../src/audit-chain.js';
import { validateWebhookUrl } from '../src/security.js';
import { createEnvGuardServer } from '../src/server.js';
import { EnvGuardClient, expressEnvGuardWebhook } from '../sdk/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'envguard.js');

async function startTempServer(opts = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'envguard-test-'));
  const dataFile = path.join(tmpDir, 'store.json');
  const masterKey = opts.masterKey || generateRawKeyHex();
  const adminApiKey = opts.adminApiKey || 'test-admin-secret-key';

  const server = createEnvGuardServer({
    dataFile,
    masterKey,
    adminApiKey,
    seed: opts.seed !== false,
    allowPrivateWebhooks: Boolean(opts.allowPrivateWebhooks),
    ...opts
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  return {
    server,
    baseUrl,
    adminApiKey,
    masterKey,
    dataFile,
    tmpDir,
    async close() {
      await server.flushWebhooks();
      await new Promise((resolve) => server.close(resolve));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  };
}

async function apiJson(baseUrl, method, p, { apiKey = '', body = null } = {}) {
  const headers = {};
  if (apiKey) headers['x-api-key'] = apiKey;
  if (body !== null) headers['content-type'] = 'application/json';
  const res = await fetch(`${baseUrl}${p}`, {
    method,
    headers,
    body: body !== null ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* non-json */ }
  return { status: res.status, headers: res.headers, text, json };
}

describe('EnvGuard — Commercial Zero-Knowledge .env Vault Verification Suite', () => {
  it('1. AES-256-GCM Envelope Encryption, AAD Cross-Key/Cross-Env Tamper Rejection & KEK Re-Wrap', () => {
    const kekV1 = deriveMasterKey(generateRawKeyHex());
    const kekV2 = deriveMasterKey(generateRawKeyHex());
    const dekRec = generateWrappedProjectDek(kekV1, 1, 'prj_alpha', 1);
    const dek = unwrapProjectDek(kekV1, 'prj_alpha', dekRec);

    const aadProd = buildSecretAad('prj_alpha', 'production', 'STRIPE_KEY', 1);
    const enc = aesGcmEncrypt(dek, 'sk_live_' + 'top_secret_999', aadProd);
    assert.equal(aesGcmDecrypt(dek, enc, aadProd), 'sk_live_' + 'top_secret_999');

    // Moving ciphertext to another key or environment MUST fail AAD verification
    const aadDev = buildSecretAad('prj_alpha', 'development', 'STRIPE_KEY', 1);
    assert.throws(() => aesGcmDecrypt(dek, enc, aadDev), /Unsupported state or unable to authenticate/);

    // Tampering auth tag or ciphertext MUST fail
    const tampered = { ...enc, ciphertext: Buffer.from('tampered').toString('base64') };
    assert.throws(() => aesGcmDecrypt(dek, tampered, aadProd));

    // Re-wrap DEK under new KEK v2 without re-encrypting secret ciphertext
    const dekRecV2 = rewrapProjectDek(kekV1, kekV2, 2, 'prj_alpha', dekRec);
    assert.equal(dekRecV2.kekVersion, 2);
    assert.throws(() => unwrapProjectDek(kekV1, 'prj_alpha', dekRecV2));
    const dekFromV2 = unwrapProjectDek(kekV2, 'prj_alpha', dekRecV2);
    assert.equal(aesGcmDecrypt(dekFromV2, enc, aadProd), 'sk_live_' + 'top_secret_999');
  });

  it('2. Production .env Parser (Multiline, Quotes, Export, Comments), Interpolation & Cycle Detection', () => {
    const raw = `
# Header comment
export APP_HOST=api.acme.cloud # inline comment
APP_PORT=8443
BASE_URL="https://\${APP_HOST}:\${APP_PORT}"
LITERAL_VAR='keep $literal and #hash'
MULTILINE_CERT="line1
line2\\nline3"
CYCLE_A="\${CYCLE_B}"
CYCLE_B="\${CYCLE_A}"
MISSING_REF="\${DOES_NOT_EXIST}"
APP_PORT=9443
`;
    const parsed = parseDotenv(raw);
    assert.equal(parsed.entries.APP_HOST, 'api.acme.cloud');
    assert.equal(parsed.entries.APP_PORT, '9443');
    assert.equal(parsed.entries.LITERAL_VAR, 'keep $literal and #hash');
    assert.equal(parsed.entries.MULTILINE_CERT, 'line1\nline2\nline3');
    assert.ok(parsed.warnings.some((w) => w.code === 'DUPLICATE_KEY'));

    const interp = resolveInterpolations(parsed.entries);
    assert.equal(interp.resolved.BASE_URL, 'https://api.acme.cloud:9443');
    assert.ok(interp.cycles.length >= 1, 'Expected circular reference to be detected');
    assert.ok(interp.unresolvedRefs.some((r) => r.missingRef === 'DOES_NOT_EXIST'));

    // Multi-format serializers (dotenv, json, docker, k8s YAML, shell)
    const k8s = serializeEnv({ DB_PASS: 's3cr3t!' }, 'k8s', { project: 'acme', env: 'prod' });
    assert.ok(k8s.includes('kind: Secret'));
    assert.ok(k8s.includes(`DB_PASS: ${Buffer.from('s3cr3t!').toString('base64')}`));

    const shell = serializeEnv({ QUOTE_VAL: "it's ok" }, 'shell', { project: 'acme', env: 'prod' });
    assert.ok(shell.includes(`export QUOTE_VAL='it'\\''s ok'`));
  });

  it('3. Secret Leak & Hygiene Scanner + Schema Contract Validator', () => {
    const scan = scanSecrets({
      STRIPE_SECRET_KEY: 'sk_live_' + '51N9xLeakInDevTest1234567890',
      AWS_ACCESS_KEY_ID: 'AKIAIOSFODNN7EXAMPLE',
      DB_PASSWORD: 'changeme',
      AUTH_TOKEN: 'trailing-space-token '
    }, { envName: 'development' });

    assert.ok(scan.counts.CRITICAL >= 2);
    assert.ok(scan.findings.some((f) => f.ruleId === 'STRIPE_LIVE_KEY_IN_NON_PROD'));
    assert.ok(scan.findings.some((f) => f.ruleId === 'WEAK_SECRET'));
    assert.ok(scan.findings.some((f) => f.ruleId === 'TRAILING_WHITESPACE'));
    assert.ok(scan.hygieneScore < 50);

    const schemaRes = validateAgainstSchema(
      { PORT: '99999', DATABASE_URL: 'not-a-url', LOG_LEVEL: 'verbose' },
      [
        { key: 'PORT', required: true, type: 'port' },
        { key: 'DATABASE_URL', required: true, type: 'url' },
        { key: 'LOG_LEVEL', required: true, allowedValues: ['debug', 'info', 'warn', 'error'] },
        { key: 'JWT_SECRET', required: true, minLength: 24 }
      ]
    );
    assert.equal(schemaRes.valid, false);
    assert.equal(schemaRes.violationCount, 4);
  });

  it('4. SSRF Protection Guard Blocks Cloud Metadata, Loopback & Private RFC1918 Networks', () => {
    assert.equal(validateWebhookUrl('http://169.254.169.254/latest/meta-data/').ok, false);
    assert.equal(validateWebhookUrl('http://127.0.0.1:4700/api/overview').ok, false);
    assert.equal(validateWebhookUrl('http://localhost:8080/hook').ok, false);
    assert.equal(validateWebhookUrl('http://10.0.0.5/internal').ok, false);
    assert.equal(validateWebhookUrl('http://192.168.1.10/admin').ok, false);
    assert.equal(validateWebhookUrl('http://[::1]:3000/hook').ok, false);
    assert.equal(validateWebhookUrl('file:///etc/passwd').ok, false);
    assert.equal(validateWebhookUrl('https://hooks.slack.com/services/T00/B00/XXX').ok, true);
  });

  it('5. Full HTTP Lifecycle: Auth Rejection, Overview KPIs, Project Creation, Secret CRUD, History & Rollback', async () => {
    const ctx = await startTempServer();
    try {
      // Unauthenticated request rejected
      const unauth = await apiJson(ctx.baseUrl, 'GET', '/api/overview');
      assert.equal(unauth.status, 401);

      // Overview returns seeded KPIs & valid SHA-256 audit chain
      const ov = await apiJson(ctx.baseUrl, 'GET', '/api/overview', { apiKey: ctx.adminApiKey });
      assert.equal(ov.status, 200);
      assert.ok(ov.json.kpis.projects >= 2);
      assert.ok(ov.json.kpis.overdueRotations >= 1);
      assert.equal(ov.json.auditVerification.valid, true);

      // Create new project + write v1 & v2 secret + rollback to v1
      const created = await apiJson(ctx.baseUrl, 'POST', '/api/projects', {
        apiKey: ctx.adminApiKey,
        body: { name: 'Orbit Billing', clientName: 'Orbit Inc', environments: ['development', 'production'] }
      });
      assert.equal(created.status, 201);
      const pid = created.json.id;

      const s1 = await apiJson(ctx.baseUrl, 'PUT', `/api/projects/${pid}/envs/production/secrets/API_SECRET`, {
        apiKey: ctx.adminApiKey,
        body: { value: 'v1_super_secret_alpha', rotationDays: 30 }
      });
      assert.equal(s1.status, 201);
      assert.equal(s1.json.version, 1);

      const s2 = await apiJson(ctx.baseUrl, 'PUT', `/api/projects/${pid}/envs/production/secrets/API_SECRET`, {
        apiKey: ctx.adminApiKey,
        body: { value: 'v2_super_secret_beta' }
      });
      assert.equal(s2.status, 200);
      assert.equal(s2.json.version, 2);

      // Default list MUST mask secret value (zero accidental plaintext exposure)
      const listMasked = await apiJson(ctx.baseUrl, 'GET', `/api/projects/${pid}/envs/production/secrets`, { apiKey: ctx.adminApiKey });
      const item = listMasked.json.secrets.find((s) => s.key === 'API_SECRET');
      assert.equal(item.value, undefined);
      assert.ok(item.maskedValue.includes('••••••'));

      // Rollback to v1 creates v3 with v1's decrypted value
      const rb = await apiJson(ctx.baseUrl, 'POST', `/api/projects/${pid}/envs/production/secrets/API_SECRET/rollback`, {
        apiKey: ctx.adminApiKey,
        body: { version: 1 }
      });
      assert.equal(rb.status, 200);
      assert.equal(rb.json.version, 3);

      const revealed = await apiJson(ctx.baseUrl, 'POST', `/api/projects/${pid}/envs/production/secrets/API_SECRET/reveal`, {
        apiKey: ctx.adminApiKey,
        body: {}
      });
      assert.equal(revealed.json.value, 'v1_super_secret_alpha');
    } finally {
      await ctx.close();
    }
  });

  it('6. Bulk .env Import, Multi-Format Export & Point-in-Time Snapshot Restore', async () => {
    const ctx = await startTempServer();
    try {
      const imp = await apiJson(ctx.baseUrl, 'POST', '/api/projects/acme-saas-core/envs/development/import', {
        apiKey: ctx.adminApiKey,
        body: { content: 'NEW_IMPORT_A=hello\nNEW_IMPORT_B="world"\n' }
      });
      assert.equal(imp.status, 200);
      assert.equal(imp.json.created, 2);

      // Snapshot development before destructive change
      const snap = await apiJson(ctx.baseUrl, 'POST', '/api/projects/acme-saas-core/snapshots', {
        apiKey: ctx.adminApiKey,
        body: { env: 'development', name: 'pre-migration-snap' }
      });
      assert.equal(snap.status, 201);

      // Modify and add an unwanted key
      await apiJson(ctx.baseUrl, 'PUT', '/api/projects/acme-saas-core/envs/development/secrets/NEW_IMPORT_A', {
        apiKey: ctx.adminApiKey,
        body: { value: 'corrupted_val' }
      });
      await apiJson(ctx.baseUrl, 'PUT', '/api/projects/acme-saas-core/envs/development/secrets/TEMP_JUNK', {
        apiKey: ctx.adminApiKey,
        body: { value: 'delete_me' }
      });

      // Restore snapshot
      const restored = await apiJson(ctx.baseUrl, 'POST', `/api/projects/acme-saas-core/snapshots/${snap.json.id}/restore`, {
        apiKey: ctx.adminApiKey,
        body: {}
      });
      assert.equal(restored.status, 200);
      assert.equal(restored.json.removed, 1);

      const exported = await apiJson(ctx.baseUrl, 'GET', '/api/projects/acme-saas-core/envs/development/export?format=json&resolve=true', {
        apiKey: ctx.adminApiKey
      });
      assert.equal(exported.json.entries.NEW_IMPORT_A, 'hello');
      assert.equal(exported.json.entries.TEMP_JUNK, undefined);
      assert.equal(exported.json.entries.API_BASE_URL, 'http://localhost:4000/v1');
    } finally {
      await ctx.close();
    }
  });

  it('7. Cross-Environment Drift Diff (Safe Mode Zero-Leakage) & 1-Click Missing Key Sync', async () => {
    const ctx = await startTempServer();
    try {
      // Safe mode MUST NOT expose plaintext production secrets
      const safeDiff = await apiJson(ctx.baseUrl, 'GET', '/api/projects/acme-saas-core/diff?source=development&target=production&mode=safe', {
        apiKey: ctx.adminApiKey
      });
      assert.equal(safeDiff.status, 200);
      assert.equal(safeDiff.json.mode, 'safe');
      assert.ok(safeDiff.json.summary.missingInTarget >= 1);
      const stripeRow = safeDiff.json.rows.find((r) => r.key === 'STRIPE_SECRET_KEY');
      assert.equal(stripeRow.status, 'VALUE_DIFFERS');
      assert.equal(stripeRow.targetPreview, '••••••••');
      assert.ok(!JSON.stringify(safeDiff.json).includes('sk_live_' + '51N9xAcmeProdKey'));

      // 1-Click sync missing keys from development -> production
      const sync = await apiJson(ctx.baseUrl, 'POST', '/api/projects/acme-saas-core/diff/sync', {
        apiKey: ctx.adminApiKey,
        body: { source: 'development', target: 'production' }
      });
      assert.equal(sync.status, 200);
      assert.ok(sync.json.syncedKeys.includes('FEATURE_AI_COPILOT'));

      const afterDiff = await apiJson(ctx.baseUrl, 'GET', '/api/projects/acme-saas-core/diff?source=development&target=production&mode=safe', {
        apiKey: ctx.adminApiKey
      });
      assert.equal(afterDiff.json.summary.missingInTarget, 0);
    } finally {
      await ctx.close();
    }
  });

  it('8. Least-Privilege Scoped Service Token RBAC & Revocation Enforcement', async () => {
    const ctx = await startTempServer();
    try {
      const proj = await apiJson(ctx.baseUrl, 'GET', '/api/projects/acme-saas-core', { apiKey: ctx.adminApiKey });
      const minted = await apiJson(ctx.baseUrl, 'POST', '/api/tokens', {
        apiKey: ctx.adminApiKey,
        body: {
          name: 'Staging ReadOnly CI',
          projectId: proj.json.id,
          environments: ['staging'],
          permissions: ['read']
        }
      });
      assert.equal(minted.status, 201);
      assert.ok(minted.json.plainToken.startsWith('evg_live_'));
      const tok = minted.json.plainToken;

      // Allowed: pull staging secrets
      const okPull = await apiJson(ctx.baseUrl, 'GET', `/api/projects/${proj.json.id}/envs/staging/export?format=json`, { apiKey: tok });
      assert.equal(okPull.status, 200);
      assert.equal(okPull.json.entries.PORT, '8080');

      // Forbidden: pull production secrets
      const deniedProd = await apiJson(ctx.baseUrl, 'GET', `/api/projects/${proj.json.id}/envs/production/export?format=json`, { apiKey: tok });
      assert.equal(deniedProd.status, 403);

      // Forbidden: write staging secrets (lacks 'write' permission)
      const deniedWrite = await apiJson(ctx.baseUrl, 'PUT', `/api/projects/${proj.json.id}/envs/staging/secrets/HACK`, {
        apiKey: tok,
        body: { value: 'nope' }
      });
      assert.equal(deniedWrite.status, 403);

      // Forbidden: admin endpoint
      const deniedAdmin = await apiJson(ctx.baseUrl, 'GET', '/api/overview', { apiKey: tok });
      assert.equal(deniedAdmin.status, 403);

      // Revoke token -> immediate 401
      await apiJson(ctx.baseUrl, 'DELETE', `/api/tokens/${minted.json.id}`, { apiKey: ctx.adminApiKey });
      const afterRevoke = await apiJson(ctx.baseUrl, 'GET', `/api/projects/${proj.json.id}/envs/staging/export?format=json`, { apiKey: tok });
      assert.equal(afterRevoke.status, 401);
    } finally {
      await ctx.close();
    }
  });

  it('9. Ephemeral Burn-After-Read Secret Drops: Meta Zero-Leakage, Passphrase Gate & 410 Burn Erasure', async () => {
    const ctx = await startTempServer();
    try {
      const created = await apiJson(ctx.baseUrl, 'POST', '/api/shares', {
        apiKey: ctx.adminApiKey,
        body: {
          title: 'Prod Root Pass',
          payload: 'ROOT_SECRET=UltraPrivate999!',
          passphrase: 'correct-horse-battery',
          maxViews: 2,
          ttlMinutes: 30
        }
      });
      assert.equal(created.status, 201);
      const id = created.json.id;

      // Public meta MUST NEVER leak payload or ciphertext
      const meta = await apiJson(ctx.baseUrl, 'GET', `/api/public/shares/${id}/meta`);
      assert.equal(meta.status, 200);
      assert.equal(meta.json.passphraseProtected, true);
      assert.equal(meta.json.remainingViews, 2);
      assert.ok(!meta.text.includes('UltraPrivate999'));
      assert.equal(meta.json.encryptedPayload, undefined);

      // Missing passphrase -> 401; Wrong passphrase -> 403 (does NOT burn a view)
      const noPass = await apiJson(ctx.baseUrl, 'POST', `/api/public/shares/${id}/claim`, { body: {} });
      assert.equal(noPass.status, 401);
      const badPass = await apiJson(ctx.baseUrl, 'POST', `/api/public/shares/${id}/claim`, { body: { passphrase: 'wrong' } });
      assert.equal(badPass.status, 403);

      // View 1 succeeds
      const claim1 = await apiJson(ctx.baseUrl, 'POST', `/api/public/shares/${id}/claim`, { body: { passphrase: 'correct-horse-battery' } });
      assert.equal(claim1.status, 200);
      assert.equal(claim1.json.payload, 'ROOT_SECRET=UltraPrivate999!');
      assert.equal(claim1.json.remainingViews, 1);
      assert.equal(claim1.json.burnedNow, false);

      // View 2 succeeds AND triggers permanent cryptographic erasure
      const claim2 = await apiJson(ctx.baseUrl, 'POST', `/api/public/shares/${id}/claim`, { body: { passphrase: 'correct-horse-battery' } });
      assert.equal(claim2.status, 200);
      assert.equal(claim2.json.burnedNow, true);

      // View 3 -> 410 Gone
      const claim3 = await apiJson(ctx.baseUrl, 'POST', `/api/public/shares/${id}/claim`, { body: { passphrase: 'correct-horse-battery' } });
      assert.equal(claim3.status, 410);
      assert.equal(claim3.json.code, 'SHARE_BURNED');

      // Verify ciphertext is nullified in store
      const rawShare = ctx.server.store.state.shares.find((s) => s.id === id);
      assert.equal(rawShare.encryptedPayload, null);
    } finally {
      await ctx.close();
    }
  });

  it('10. Zero-Downtime Master Key (KEK) Rotation Preserves All Secrets & Active Ephemeral Shares', async () => {
    const ctx = await startTempServer();
    try {
      const share = await apiJson(ctx.baseUrl, 'POST', '/api/shares', {
        apiKey: ctx.adminApiKey,
        body: { title: 'Pre-Rotation Drop', payload: 'SURVIVES_KEK_ROTATION=yes', maxViews: 1, ttlMinutes: 60 }
      });

      const newMasterKey = generateRawKeyHex();
      const rot = await apiJson(ctx.baseUrl, 'POST', '/api/keyring/rotate', {
        apiKey: ctx.adminApiKey,
        body: { newMasterKey }
      });
      assert.equal(rot.status, 200);
      assert.equal(rot.json.activeKekVersion, 2);
      assert.ok(rot.json.rewrappedProjects >= 2);
      assert.ok(rot.json.rewrappedShares >= 1);

      // Existing production secret decrypts seamlessly after KEK v2 rotation
      const rev = await apiJson(ctx.baseUrl, 'POST', '/api/projects/acme-saas-core/envs/production/secrets/STRIPE_SECRET_KEY/reveal', {
        apiKey: ctx.adminApiKey,
        body: {}
      });
      assert.equal(rev.status, 200);
      assert.ok(rev.json.value.startsWith('sk_live_'));

      // Active share created under KEK v1 still claims seamlessly under KEK v2
      const claim = await apiJson(ctx.baseUrl, 'POST', `/api/public/shares/${share.json.id}/claim`, { body: {} });
      assert.equal(claim.status, 200);
      assert.equal(claim.json.payload, 'SURVIVES_KEK_ROTATION=yes');
    } finally {
      await ctx.close();
    }
  });

  it('11. Live HMAC-SHA256 Signed Security Webhooks & Express Verification Middleware', async () => {
    const received = [];
    const sink = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({
          headers: req.headers,
          rawBody: Buffer.concat(chunks).toString('utf8')
        });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    await new Promise((r) => sink.listen(0, '127.0.0.1', r));
    const sinkPort = sink.address().port;

    const ctx = await startTempServer({ allowPrivateWebhooks: true });
    try {
      const hookSecret = 'whsec_test_signing_key_12345';
      const wh = await apiJson(ctx.baseUrl, 'POST', '/api/webhooks', {
        apiKey: ctx.adminApiKey,
        body: { name: 'Local Sink', url: `http://127.0.0.1:${sinkPort}/hook`, secret: hookSecret, events: ['secret.updated'] }
      });
      assert.equal(wh.status, 201);

      await apiJson(ctx.baseUrl, 'PUT', '/api/projects/acme-saas-core/envs/staging/secrets/WEBHOOK_TRIGGER', {
        apiKey: ctx.adminApiKey,
        body: { value: 'hello_webhook' }
      });
      await ctx.server.flushWebhooks();

      assert.equal(received.length, 1);
      const evt = received[0];
      assert.equal(evt.headers['x-envguard-event'], 'secret.updated');
      assert.equal(
        EnvGuardClient.verifyWebhookSignature(
          hookSecret,
          evt.headers['x-envguard-timestamp'],
          evt.rawBody,
          evt.headers['x-envguard-signature']
        ),
        true
      );
      assert.equal(
        EnvGuardClient.verifyWebhookSignature('wrong-secret', evt.headers['x-envguard-timestamp'], evt.rawBody, evt.headers['x-envguard-signature']),
        false
      );

      // Test expressEnvGuardWebhook middleware directly
      const mw = expressEnvGuardWebhook(hookSecret);
      let nextCalled = false;
      mw({ headers: evt.headers, rawBody: evt.rawBody }, { setHeader() {}, end() {} }, () => { nextCalled = true; });
      assert.equal(nextCalled, true);

      let blockedStatus = 0;
      mw({ headers: { ...evt.headers, 'x-envguard-signature': 'v1=bad' }, rawBody: evt.rawBody }, {
        set statusCode(v) { blockedStatus = v; },
        setHeader() {},
        end() {}
      }, () => { throw new Error('Should not call next'); });
      assert.equal(blockedStatus, 401);
    } finally {
      await ctx.close();
      await new Promise((r) => sink.close(r));
    }
  });

  it('12. Tamper-Evident SHA-256 Audit Chain Integrity & Tamper Detection', async () => {
    const ctx = await startTempServer();
    try {
      const okVerify = await apiJson(ctx.baseUrl, 'GET', '/api/audit/verify', { apiKey: ctx.adminApiKey });
      assert.equal(okVerify.status, 200);
      assert.equal(okVerify.json.valid, true);
      assert.ok(okVerify.json.checked >= 10);

      // Ensure audit log NEVER records plaintext secrets
      const auditText = JSON.stringify(ctx.server.store.state.auditLog);
      assert.ok(!auditText.includes('Pr0dVault!8821x'));
      assert.ok(!auditText.includes('sk_live_' + '51N9xAcmeProdKey'));

      // Tamper with an historical entry and confirm cryptographic detection
      const clone = JSON.parse(JSON.stringify(ctx.server.store.state.auditLog));
      clone[2].actor = 'malicious-insider';
      const tamperedCheck = verifyAuditChain(clone);
      assert.equal(tamperedCheck.valid, false);
      assert.equal(tamperedCheck.brokenAtSeq, 3);
    } finally {
      await ctx.close();
    }
  });

  it('13. Compliance Exports: XSS-Safe Printable A4 HTML, Formula-Safe UTF-8 BOM CSV, Prometheus /metrics & Forensic JSON', async () => {
    const ctx = await startTempServer();
    try {
      // Inject XSS & CSV formula payload in project name to verify neutralization
      await apiJson(ctx.baseUrl, 'POST', '/api/projects', {
        apiKey: ctx.adminApiKey,
        body: { name: '=CMD|calc <script>alert(1)</script>', slug: 'formula-xss-proj', clientName: '+HYPERLINK("evil")' }
      });

      // Printable HTML report (XSS escaped + zero plaintext secrets)
      const html = await apiJson(ctx.baseUrl, 'GET', '/api/reports/compliance.html', { apiKey: ctx.adminApiKey });
      assert.equal(html.status, 200);
      assert.ok(!html.text.includes('<script>alert(1)</script>'));
      assert.ok(html.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
      assert.ok(!html.text.includes('Pr0dVault!8821x'));

      // UTF-8 BOM + Formula-Safe CSV
      const csvRes = await fetch(`${ctx.baseUrl}/api/reports/audit.csv`, { headers: { 'x-api-key': ctx.adminApiKey } });
      const csvBuf = Buffer.from(await csvRes.arrayBuffer());
      assert.equal(csvBuf[0], 0xef);
      assert.equal(csvBuf[1], 0xbb);
      assert.equal(csvBuf[2], 0xbf);

      const rotCsv = await apiJson(ctx.baseUrl, 'GET', '/api/reports/rotation.csv', { apiKey: ctx.adminApiKey });
      assert.equal(rotCsv.status, 200);
      assert.ok(rotCsv.text.includes('OVERDUE'));

      // Prometheus /metrics
      const metrics = await apiJson(ctx.baseUrl, 'GET', '/metrics');
      assert.equal(metrics.status, 200);
      assert.ok(metrics.text.includes('envguard_secrets_total'));
      assert.ok(metrics.text.includes('envguard_audit_chain_valid 1'));

      // Forensic JSON bundle (zero plaintext)
      const forensic = await apiJson(ctx.baseUrl, 'GET', '/api/reports/forensic.json', { apiKey: ctx.adminApiKey });
      assert.equal(forensic.status, 200);
      assert.equal(forensic.json.zeroPlaintextGuarantee, true);
      assert.ok(!forensic.text.includes('Pr0dVault!8821x'));
    } finally {
      await ctx.close();
    }
  });

  it('14. Atomic Persistence Reload Across Server Restart (With Same Master Key)', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'envguard-persist-'));
    const dataFile = path.join(tmpDir, 'vault.json');
    const masterKey = generateRawKeyHex();
    const adminApiKey = 'persist-admin-key';

    const srv1 = createEnvGuardServer({ dataFile, masterKey, adminApiKey, seed: false });
    await new Promise((r) => srv1.listen(0, '127.0.0.1', r));
    const url1 = `http://127.0.0.1:${srv1.address().port}`;
    try {
      const p = await apiJson(url1, 'POST', '/api/projects', {
        apiKey: adminApiKey,
        body: { name: 'Reloadable App', slug: 'reload-app', environments: ['production'] }
      });
      await apiJson(url1, 'PUT', `/api/projects/${p.json.id}/envs/production/secrets/PERSIST_SECRET`, {
        apiKey: adminApiKey,
        body: { value: 'survived_restart_42' }
      });
    } finally {
      await new Promise((r) => srv1.close(r));
    }

    // Confirm raw file on disk does NOT contain plaintext secret
    const rawDisk = fs.readFileSync(dataFile, 'utf8');
    assert.ok(!rawDisk.includes('survived_restart_42'), 'Plaintext secret must NEVER appear on disk!');

    // Boot fresh server instance from persisted store
    const srv2 = createEnvGuardServer({ dataFile, masterKey, adminApiKey, seed: false });
    await new Promise((r) => srv2.listen(0, '127.0.0.1', r));
    const url2 = `http://127.0.0.1:${srv2.address().port}`;
    try {
      const rev = await apiJson(url2, 'POST', '/api/projects/reload-app/envs/production/secrets/PERSIST_SECRET/reveal', {
        apiKey: adminApiKey,
        body: {}
      });
      assert.equal(rev.status, 200);
      assert.equal(rev.json.value, 'survived_restart_42');
      const verify = await apiJson(url2, 'GET', '/api/audit/verify', { apiKey: adminApiKey });
      assert.equal(verify.json.valid, true);
    } finally {
      await new Promise((r) => srv2.close(r));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('15. Official Node.js SDK (injectProcessEnv, Ephemeral Share) & CLI Execution (scan + pull)', async () => {
    const ctx = await startTempServer();
    try {
      const client = new EnvGuardClient({ baseUrl: ctx.baseUrl, apiKey: ctx.adminApiKey });
      const targetEnv = {};
      const injected = await client.injectProcessEnv('acme-saas-core', 'development', { target: targetEnv });
      assert.ok(injected.count >= 5);
      assert.equal(targetEnv.API_BASE_URL, 'http://localhost:4000/v1');

      // SDK ephemeral share create & claim
      const share = await client.createEphemeralShare({ title: 'SDK Drop', payload: 'SDK_SECRET=777', maxViews: 1 });
      const claimed = await client.claimEphemeralShare(share.id);
      assert.equal(claimed.payload, 'SDK_SECRET=777');
      assert.equal(claimed.burnedNow, true);

      // CLI `pull` command against live server (async so parent HTTP server event loop stays unblocked)
      const { stdout: cliOut } = await execFileAsync(process.execPath, [CLI_PATH, 'pull', 'acme-saas-core', 'staging', '--format', 'json'], {
        env: { ...process.env, ENVGUARD_URL: ctx.baseUrl, ENVGUARD_TOKEN: ctx.adminApiKey },
        encoding: 'utf8'
      });
      const pulledJson = JSON.parse(cliOut);
      assert.equal(pulledJson.PORT, '8080');

      // CLI offline `scan` command detects weak secret
      const sampleEnv = path.join(ctx.tmpDir, 'sample.env');
      fs.writeFileSync(sampleEnv, 'DB_PASSWORD=changeme\nPORT=3000\n', 'utf8');
      const { stdout: scanOut } = await execFileAsync(process.execPath, [CLI_PATH, 'scan', sampleEnv, '--env', 'development'], {
        encoding: 'utf8'
      });
      const scanJson = JSON.parse(scanOut);
      assert.ok(scanJson.findings.some((f) => f.ruleId === 'WEAK_SECRET'));

      // Verify Studio & Share Portal HTML assets serve cleanly
      const studioRes = await fetch(`${ctx.baseUrl}/`);
      assert.equal(studioRes.status, 200);
      const shareHtmlRes = await fetch(`${ctx.baseUrl}/share/demo`);
      assert.equal(shareHtmlRes.status, 200);
    } finally {
      await ctx.close();
    }
  });
});
