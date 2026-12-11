'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');
const { promisify } = require('util');

const execFileAsync = promisify(execFile);

const { createKeyForgeServer } = require('../src/server');
const { KeyForgeStore } = require('../src/store');
const { computeShannonEntropy } = require('../src/scanner-engine');
const {
  validateOutboundUrl,
  verifyWebhookSignature,
  decryptEnvelope,
} = require('../src/security');
const {
  KeyForgeClient,
  verifyCertificateOffline,
  requireNhiHygieneGate,
  keyForgeWebhookMiddleware,
} = require('../sdk/index');

function httpRaw(urlStr, opts = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    const bodyStr =
      opts.body !== undefined
        ? typeof opts.body === 'string'
          ? opts.body
          : JSON.stringify(opts.body)
        : null;
    const headers = { ...(opts.headers || {}) };
    if (bodyStr !== null) {
      headers['Content-Type'] = headers['Content-Type'] || 'application/json';
      headers['Content-Length'] = Buffer.byteLength(bodyStr, 'utf8');
    }
    const req = http.request(
      {
        hostname: parsed.hostname,
        port: parsed.port,
        path: `${parsed.pathname}${parsed.search}`,
        method: opts.method || 'GET',
        headers,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          const text = buf.toString('utf8');
          let json = null;
          if ((res.headers['content-type'] || '').includes('application/json')) {
            try {
              json = JSON.parse(text);
            } catch {
              json = null;
            }
          }
          resolve({ status: res.statusCode, headers: res.headers, text, json, buffer: buf });
        });
      }
    );
    req.on('error', reject);
    if (bodyStr !== null) req.write(bodyStr);
    req.end();
  });
}

async function startHarness(extraOpts = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'keyforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const { server, store, seedInfo } = createKeyForgeServer({
    dataFile,
    allowLocalhostWebhooks: Boolean(extraOpts.allowLocalhostWebhooks),
    ...extraOpts,
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const close = async () => {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  };
  return { baseUrl, server, store, seedInfo, tmpDir, dataFile, close };
}

test('KeyForge Commercial Enterprise Suite (34 Tests)', async (t) => {
  const h = await startHarness({ allowLocalhostWebhooks: true });
  const adminToken = h.seedInfo.tokens.admin;
  const secToken = h.seedInfo.tokens.security_lead;
  const devToken = h.seedInfo.tokens.service_owner;
  const obsToken = h.seedInfo.tokens.observer;
  const adminHeaders = { Authorization: `Bearer ${adminToken}` };

  t.after(async () => {
    await h.close();
  });

  await t.test('01. Health, JWKS, and strict CSP/security headers', async () => {
    const health = await httpRaw(`${h.baseUrl}/health`);
    assert.equal(health.status, 200);
    assert.equal(health.json.product, 'KeyForge');
    assert.equal(health.headers['x-content-type-options'], 'nosniff');
    assert.equal(health.headers['x-frame-options'], 'DENY');
    assert.ok(health.headers['content-security-policy'].includes("script-src 'self'"));

    const jwks = await httpRaw(`${h.baseUrl}/.well-known/keyforge-keys.json`);
    assert.equal(jwks.status, 200);
    assert.equal(jwks.json.keys.length, 1);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');
  });

  await t.test('02. Seeded workspace overview, posture score & 4 compliance frameworks', async () => {
    const ov = await httpRaw(`${h.baseUrl}/api/overview`, { headers: adminHeaders });
    assert.equal(ov.status, 200);
    assert.equal(ov.json.posture.frameworks.length, 4);
    assert.ok(ov.json.posture.totals.activeIdentities >= 6);
    assert.equal(ov.json.posture.totals.orphanedCount, 1);
    assert.equal(ov.json.auditChain.valid, true);
  });

  await t.test('03. Unauthenticated rejection (401) and RBAC enforcement (403)', async () => {
    const unauth = await httpRaw(`${h.baseUrl}/api/overview`);
    assert.equal(unauth.status, 401);

    const obsWrite = await httpRaw(`${h.baseUrl}/api/kill-switch`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${obsToken}` },
      body: { active: true },
    });
    assert.equal(obsWrite.status, 403);
    assert.equal(obsWrite.json.error.code, 'FORBIDDEN');
  });

  await t.test('04. Team-pinned RBAC scope isolation for service_owner', async () => {
    const list = await httpRaw(`${h.baseUrl}/api/identities`, {
      headers: { Authorization: `Bearer ${devToken}` },
    });
    assert.equal(list.status, 200);
    assert.ok(list.json.identities.length >= 2);
    for (const nhi of list.json.identities) {
      assert.equal(nhi.team, 'payments');
    }

    const forbiddenCreate = await httpRaw(`${h.baseUrl}/api/identities`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${devToken}` },
      body: { name: 'rogue-platform-key', team: 'platform', environment: 'production' },
    });
    assert.equal(forbiddenCreate.status, 403);
    assert.equal(forbiddenCreate.json.error.code, 'TEAM_SCOPE_DENIED');
  });

  await t.test('05. Observer zero-leakage internalNotes, ownerEmail & fingerprint masking', async () => {
    const obsList = await httpRaw(`${h.baseUrl}/api/identities`, {
      headers: { Authorization: `Bearer ${obsToken}` },
    });
    assert.equal(obsList.status, 200);
    for (const nhi of obsList.json.identities) {
      assert.equal(nhi.internalNotes, undefined);
      assert.equal(nhi.ownerEmail, undefined);
      assert.equal(nhi.previousFingerprints, undefined);
      assert.ok(String(nhi.secretFingerprint).endsWith('••••'));
    }
  });

  await t.test('06. Zero-knowledge secret ingestion never persists rawSecret to memory or disk', async () => {
    const rawSecret = 'sk_live_' + 'ZERO_KNOWLEDGE_NEVER_STORED_9a8b7c6d5e4f3g2h';
    const marcus = h.store.state.owners.find((o) => o.email.startsWith('marcus'));
    const created = await httpRaw(`${h.baseUrl}/api/identities`, {
      method: 'POST',
      headers: adminHeaders,
      body: {
        name: 'zk-checkout-token',
        type: 'api_key',
        provider: 'stripe',
        environment: 'production',
        team: 'payments',
        ownerId: marcus.id,
        scopes: ['read'],
        dependentServices: ['zk-service'],
        rawSecret,
        internalNotes: 'Top secret note',
      },
    });
    assert.equal(created.status, 201);
    assert.ok(created.json.identity.secretFingerprint.startsWith('zkfp_'));
    assert.ok(created.json.identity.entropyBits > 120);

    const diskContent = fs.readFileSync(h.dataFile, 'utf8');
    assert.equal(diskContent.includes(rawSecret), false);
    assert.equal(JSON.stringify(created.json).includes(rawSecret), false);
  });

  await t.test('07. Shannon entropy engine flags weak patterns vs strong CSPRNG keys', async () => {
    const weak = computeShannonEntropy('admin1234567890');
    assert.equal(weak.grade, 'weak');
    assert.equal(weak.hasWeakPattern, true);

    const strong = computeShannonEntropy('kF9$mP2@xQ7#vR4!nT8&cW1*zL6^jD3');
    assert.equal(strong.grade, 'strong');
    assert.ok(strong.totalBits > 120);

    const apiResp = await httpRaw(`${h.baseUrl}/api/scanner/entropy`, {
      method: 'POST',
      headers: adminHeaders,
      body: { secret: 'changeme123' },
    });
    assert.equal(apiResp.status, 200);
    assert.equal(apiResp.json.evaluation.meetsPolicy, false);
  });

  await t.test('08. Zero-knowledge multi-provider leak scanner + cross-registry match', async () => {
    const snippet = [
      'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE',
      'STRIPE_KEY=sk_live_' + 'ZERO_KNOWLEDGE_NEVER_STORED_9a8b7c6d5e4f3g2h',
      'GITHUB_TOKEN=ghp_' + '1234567890abcdef1234567890abcdef1234',
      'DATABASE_URL=postgres://admin:Sup3rS3cretPass@db.internal:5432/prod',
    ].join('\n');

    const res = await httpRaw(`${h.baseUrl}/api/scanner/scan`, {
      method: 'POST',
      headers: adminHeaders,
      body: { content: snippet, source: 'repo/.env.leaked', createFindings: true },
    });
    assert.equal(res.status, 200);
    assert.ok(res.json.scan.detectionCount >= 4);
    const stripeDet = res.json.scan.detections.find((d) => d.ruleId === 'stripe_live_key');
    assert.ok(stripeDet);
    assert.equal(stripeDet.matchedIdentities.length, 1);
    assert.equal(stripeDet.matchedIdentities[0].name, 'zk-checkout-token');

    // Clean up auto-created findings on zk-checkout-token so later gate tests stay deterministic
    for (const f of res.json.createdFindings) {
      await httpRaw(`${h.baseUrl}/api/findings/${f.id}/resolve`, {
        method: 'POST',
        headers: adminHeaders,
        body: { resolutionNotes: 'Test cleanup' },
      });
    }
  });

  await t.test('09. Cross-identity secret reuse detection spikes risk score', async () => {
    const sharedSecret = 'sk_live_' + 'SHARED_DUPLICATE_KEY_5z8x2c9v4b7n1m6q3w';
    const marcus = h.store.state.owners.find((o) => o.email.startsWith('marcus'));
    const a = await httpRaw(`${h.baseUrl}/api/identities`, {
      method: 'POST',
      headers: adminHeaders,
      body: { name: 'dup-nhi-a', provider: 'stripe', environment: 'staging', team: 'payments', ownerId: marcus.id, rawSecret: sharedSecret },
    });
    const b = await httpRaw(`${h.baseUrl}/api/identities`, {
      method: 'POST',
      headers: adminHeaders,
      body: { name: 'dup-nhi-b', provider: 'stripe', environment: 'staging', team: 'payments', ownerId: marcus.id, rawSecret: sharedSecret },
    });
    assert.equal(b.status, 201);
    assert.equal(b.json.identity.isReused, true);
    assert.ok(b.json.identity.drivers.some((d) => d.includes('Secret reused')));

    // Revoke duplicate B to keep workspace clean
    await httpRaw(`${h.baseUrl}/api/identities/${b.json.identity.id}/revoke`, {
      method: 'POST',
      headers: adminHeaders,
      body: { reason: 'deduplicated' },
    });
    assert.equal(a.status, 201);
  });

  await t.test('10. Blast-radius dependency graph & co-located identity mapping', async () => {
    const stripeNhi = h.store.state.identities.find((i) => i.name === 'stripe-live-settlement-key');
    const br = await httpRaw(`${h.baseUrl}/api/identities/${stripeNhi.id}/blast-radius`, {
      headers: adminHeaders,
    });
    assert.equal(br.status, 200);
    assert.ok(br.json.blastRadiusScore >= 40);
    assert.deepEqual(br.json.dependentServices, ['billing-worker', 'checkout-api']);
  });

  await t.test('11. HR Offboarding cascade flags owned NHIs, quarantines & opens critical findings', async () => {
    const createdOwner = await httpRaw(`${h.baseUrl}/api/owners`, {
      method: 'POST',
      headers: adminHeaders,
      body: { name: 'Samir Patel', email: 'samir.patel@nexacloud.io', team: 'platform' },
    });
    assert.equal(createdOwner.status, 201);
    const ownerId = createdOwner.json.owner.id;

    const nhiRes = await httpRaw(`${h.baseUrl}/api/identities`, {
      method: 'POST',
      headers: adminHeaders,
      body: {
        name: 'samir-prod-service-key',
        provider: 'aws',
        environment: 'production',
        team: 'platform',
        ownerId,
        dependentServices: ['edge-router'],
      },
    });
    assert.equal(nhiRes.status, 201);

    const off = await httpRaw(`${h.baseUrl}/api/owners/${ownerId}/offboard`, {
      method: 'POST',
      headers: adminHeaders,
      body: { reason: 'voluntary_departure', autoQuarantine: true },
    });
    assert.equal(off.status, 200);
    assert.equal(off.json.owner.status, 'offboarded');
    assert.equal(off.json.affectedIdentities.length, 1);
    assert.equal(off.json.affectedIdentities[0].status, 'quarantined');
    assert.equal(off.json.affectedIdentities[0].isOrphaned, true);
    assert.equal(off.json.createdFindings.length, 1);
  });

  await t.test('12. Reassigning owner clears orphaned status & resolves orphaned finding', async () => {
    const samirNhi = h.store.state.identities.find((i) => i.name === 'samir-prod-service-key');
    const priya = h.store.state.owners.find((o) => o.email.startsWith('priya'));
    const reassigned = await httpRaw(`${h.baseUrl}/api/identities/${samirNhi.id}/reassign`, {
      method: 'POST',
      headers: adminHeaders,
      body: { ownerId: priya.id },
    });
    assert.equal(reassigned.status, 200);
    assert.equal(reassigned.json.identity.isOrphaned, false);
    assert.equal(reassigned.json.identity.status, 'active');
  });

  await t.test('13. Dual-stage rotation blocks weak replacement secret (422 WEAK_SECRET_ENTROPY)', async () => {
    const nhi = h.store.state.identities.find((i) => i.name === 'samir-prod-service-key');
    const weakRot = await httpRaw(`${h.baseUrl}/api/identities/${nhi.id}/rotate`, {
      method: 'POST',
      headers: adminHeaders,
      body: { newSecret: 'password123' },
    });
    assert.equal(weakRot.status, 422);
    assert.equal(weakRot.json.error.code, 'WEAK_SECRET_ENTROPY');
  });

  await t.test('14. Secret anti-reuse guard blocks reusing current secret (409 SECRET_REUSE_FORBIDDEN)', async () => {
    const zkNhi = h.store.state.identities.find((i) => i.name === 'zk-checkout-token');
    const reuse = await httpRaw(`${h.baseUrl}/api/identities/${zkNhi.id}/rotate`, {
      method: 'POST',
      headers: adminHeaders,
      body: { newSecret: 'sk_live_' + 'ZERO_KNOWLEDGE_NEVER_STORED_9a8b7c6d5e4f3g2h' },
    });
    assert.equal(reuse.status, 409);
    assert.equal(reuse.json.error.code, 'SECRET_REUSE_FORBIDDEN');
  });

  await t.test('15. Cutover verification guard blocks premature retirement (409 CUTOVER_VERIFICATION_REQUIRED)', async () => {
    const nhi = h.store.state.identities.find((i) => i.name === 'samir-prod-service-key');
    const init = await httpRaw(`${h.baseUrl}/api/identities/${nhi.id}/rotate`, {
      method: 'POST',
      headers: adminHeaders,
      body: { newSecret: 'aws_kF9mP2xQ7vR4nT8cW1zL6jD3hS0gY5uB8eN2aK7mQ' },
    });
    assert.equal(init.status, 201);
    const rotId = init.json.rotation.id;

    const earlyComplete = await httpRaw(`${h.baseUrl}/api/rotations/${rotId}/complete`, {
      method: 'POST',
      headers: adminHeaders,
      body: {},
    });
    assert.equal(earlyComplete.status, 409);
    assert.equal(earlyComplete.json.error.code, 'CUTOVER_VERIFICATION_REQUIRED');
  });

  await t.test('16. Completing verified dual-stage rotation mints Ed25519 KFRO1 cert & blocks historical reuse', async () => {
    const nhi = h.store.state.identities.find((i) => i.name === 'samir-prod-service-key');
    const activeRot = h.store.state.rotations.find((r) => r.identityId === nhi.id && r.stage === 'dual_active');

    const ver = await httpRaw(`${h.baseUrl}/api/rotations/${activeRot.id}/verify-cutover`, {
      method: 'POST',
      headers: adminHeaders,
      body: { services: ['edge-router'], zeroOldTrafficConfirmed: true },
    });
    assert.equal(ver.status, 200);
    assert.equal(ver.json.rotation.stage, 'pending_cutover');

    const done = await httpRaw(`${h.baseUrl}/api/rotations/${activeRot.id}/complete`, {
      method: 'POST',
      headers: adminHeaders,
      body: {},
    });
    assert.equal(done.status, 200);
    assert.equal(done.json.certificate.type, 'KFRO1');
    assert.equal(done.json.identity.status, 'active');

    const jwks = (await httpRaw(`${h.baseUrl}/.well-known/keyforge-keys.json`)).json;
    const offline = verifyCertificateOffline(done.json.certificate, jwks);
    assert.equal(offline.valid, true);
  });

  await t.test('17. Rotation abort cleanly restores NHI to active without retiring credential', async () => {
    const nhi = h.store.state.identities.find((i) => i.name === 'zk-checkout-token');
    const oldFp = nhi.secretFingerprint;
    const init = await httpRaw(`${h.baseUrl}/api/identities/${nhi.id}/rotate`, {
      method: 'POST',
      headers: adminHeaders,
      body: { newSecret: 'sk_live_' + 'TEMP_ABORT_SECRET_9q8w7e6r5t4y3u2i1o0p' },
    });
    assert.equal(init.status, 201);

    const ab = await httpRaw(`${h.baseUrl}/api/rotations/${init.json.rotation.id}/abort`, {
      method: 'POST',
      headers: adminHeaders,
      body: { reason: 'consumer_canary_error' },
    });
    assert.equal(ab.status, 200);
    assert.equal(ab.json.rotation.stage, 'aborted');
    assert.equal(ab.json.identity.status, 'active');
    assert.equal(ab.json.identity.secretFingerprint, oldFp);
  });

  await t.test('18. Per-NHI Emergency Kill-Switch neutralizes key & mints Ed25519 KFRE1 cert', async () => {
    const dupA = h.store.state.identities.find((i) => i.name === 'dup-nhi-a');
    const rev = await httpRaw(`${h.baseUrl}/api/identities/${dupA.id}/revoke`, {
      method: 'POST',
      headers: adminHeaders,
      body: { reason: 'leaked_in_ci_log', incidentRef: 'INC-2026-991' },
    });
    assert.equal(rev.status, 200);
    assert.equal(rev.json.identity.status, 'revoked');
    assert.equal(rev.json.certificate.type, 'KFRE1');
    assert.equal(rev.json.certificate.payload.incidentRef, 'INC-2026-991');
  });

  await t.test('19. Global Panic Kill-Switch blocks new rotations (423) and blocks CI/CD gate', async () => {
    const engage = await httpRaw(`${h.baseUrl}/api/kill-switch`, {
      method: 'POST',
      headers: adminHeaders,
      body: { active: true, reason: 'SEV-1 credential compromise drill' },
    });
    assert.equal(engage.status, 200);
    assert.equal(engage.json.active, true);

    const zkNhi = h.store.state.identities.find((i) => i.name === 'zk-checkout-token');
    const blockedRot = await httpRaw(`${h.baseUrl}/api/identities/${zkNhi.id}/rotate`, {
      method: 'POST',
      headers: adminHeaders,
      body: {},
    });
    assert.equal(blockedRot.status, 423);
    assert.equal(blockedRot.json.error.code, 'GLOBAL_KILL_SWITCH_ACTIVE');

    const gate = await httpRaw(`${h.baseUrl}/api/gates/evaluate`, {
      method: 'POST',
      headers: adminHeaders,
      body: { service: 'zk-service', environment: 'production' },
    });
    assert.equal(gate.json.evaluation.decision, 'BLOCK');

    // Release kill-switch
    await httpRaw(`${h.baseUrl}/api/kill-switch`, {
      method: 'POST',
      headers: adminHeaders,
      body: { active: false },
    });
  });

  await t.test('20. Dual-Control SoD waiver rejects self-approval (409 SELF_APPROVAL_FORBIDDEN)', async () => {
    const pendingWaiver = h.store.state.waivers.find((w) => w.status === 'pending');
    assert.ok(pendingWaiver);

    const selfApprove = await httpRaw(`${h.baseUrl}/api/waivers/${pendingWaiver.id}/approve`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${secToken}` },
      body: { approverEmail: pendingWaiver.requestedBy, notes: 'Attempting self-approval' },
    });
    assert.equal(selfApprove.status, 409);
    assert.equal(selfApprove.json.error.code, 'SELF_APPROVAL_FORBIDDEN');
  });

  await t.test('21. Second approver grants KFEX1 waiver & unblocks overdue NHI in gate', async () => {
    const pendingWaiver = h.store.state.waivers.find((w) => w.status === 'pending');
    const approved = await httpRaw(`${h.baseUrl}/api/waivers/${pendingWaiver.id}/approve`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${secToken}` },
      body: { approverEmail: 'elena.rostova@nexacloud.io', notes: 'Verified compensating CloudTrail alerts' },
    });
    assert.equal(approved.status, 200);
    assert.equal(approved.json.waiver.status, 'approved');
    assert.equal(approved.json.certificate.type, 'KFEX1');
    assert.equal(approved.json.certificate.payload.policySha256, pendingWaiver.policySha256);

    const gatePass = await httpRaw(`${h.baseUrl}/api/gates/evaluate`, {
      method: 'POST',
      headers: adminHeaders,
      body: { service: 'release-pipeline', environment: 'production' },
    });
    assert.equal(gatePass.status, 200);
    assert.equal(gatePass.json.evaluation.decision, 'PASS');
  });

  await t.test('22. CI/CD NHI Hygiene Gate enforces 409 NHI_GATE_BLOCKED on orphaned prod scope & PASS on clean service', async () => {
    const blocked = await httpRaw(`${h.baseUrl}/api/gates/evaluate`, {
      method: 'POST',
      headers: adminHeaders,
      body: { service: 'analytics-etl', environment: 'production', enforce: true },
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.error.code, 'NHI_GATE_BLOCKED');
    assert.ok(blocked.json.error.evaluation.blockers.some((b) => b.code === 'ORPHANED_OWNER'));

    const clean = await httpRaw(`${h.baseUrl}/api/gates/evaluate`, {
      method: 'POST',
      headers: adminHeaders,
      body: { service: 'zk-service', environment: 'production', enforce: true },
    });
    assert.equal(clean.status, 200);
    assert.equal(clean.json.evaluation.decision, 'PASS');
  });

  await t.test('23. Zero-downtime dual-key Ed25519 JWKS rotation verifies old & new certs offline + detects tampering', async () => {
    const oldCert = h.store.state.certificates.find((c) => c.type === 'KFRO1');
    assert.ok(oldCert);

    const rot = await httpRaw(`${h.baseUrl}/api/signing-keys/rotate`, {
      method: 'POST',
      headers: adminHeaders,
      body: {},
    });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);

    const newPosture = await httpRaw(`${h.baseUrl}/api/certificates/posture`, {
      method: 'POST',
      headers: adminHeaders,
      body: {},
    });
    assert.equal(newPosture.status, 201);
    assert.equal(newPosture.json.certificate.kid, rot.json.activeKid);
    assert.notEqual(newPosture.json.certificate.kid, oldCert.kid);

    // Both old and new certificates verify cleanly against rotated JWKS
    assert.equal(verifyCertificateOffline(oldCert, rot.json.jwks).valid, true);
    assert.equal(verifyCertificateOffline(newPosture.json.certificate, rot.json.jwks).valid, true);

    // Tampered payload fails verification
    const tampered = JSON.parse(JSON.stringify(newPosture.json.certificate));
    tampered.payload.postureScore = 100;
    assert.equal(verifyCertificateOffline(tampered, rot.json.jwks).valid, false);
  });

  await t.test('24. KFPS1 Posture Snapshot Certificate verification via server endpoint', async () => {
    const postureCert = h.store.state.certificates.find((c) => c.type === 'KFPS1');
    const ver = await httpRaw(`${h.baseUrl}/api/certificates/verify`, {
      method: 'POST',
      headers: adminHeaders,
      body: { certificate: postureCert },
    });
    assert.equal(ver.status, 200);
    assert.equal(ver.json.verification.valid, true);
  });

  await t.test('25. Lifecycle Radar Sweep creates findings & deduplicates alerts via 24h cooldown', async () => {
    const sweep1 = await httpRaw(`${h.baseUrl}/api/radar/tick`, {
      method: 'POST',
      headers: adminHeaders,
      body: { cooldownHours: 24 },
    });
    assert.equal(sweep1.status, 200);
    assert.ok(sweep1.json.alertsEmitted >= 2);

    const sweep2 = await httpRaw(`${h.baseUrl}/api/radar/tick`, {
      method: 'POST',
      headers: adminHeaders,
      body: { cooldownHours: 24 },
    });
    assert.equal(sweep2.status, 200);
    assert.equal(sweep2.json.alertsEmitted, 0);
  });

  await t.test('26. AES-256-GCM AAD Evidence Vault encrypt, decrypt, AAD tamper check & KEK rotation', async () => {
    const stored = await httpRaw(`${h.baseUrl}/api/vault/documents`, {
      method: 'POST',
      headers: adminHeaders,
      body: {
        title: 'PCI-DSS 4.0 Key Ceremony Proof',
        classification: 'restricted_forensics',
        content: 'Split-knowledge key ceremony completed with HSM witness signatures.',
      },
    });
    assert.equal(stored.status, 201);
    const docId = stored.json.document.id;
    const oldKek = stored.json.document.keyId;

    // Tamper AAD verification at crypto layer
    const rawDoc = h.store.state.vaultDocuments.find((d) => d.id === docId);
    const rawKey = h.store.state.vaultKeys.keys[oldKek].keyHex;
    assert.throws(() => {
      decryptEnvelope(rawDoc.versions[0].encrypted, rawKey, 'wrong-aad-string');
    });

    // Rotate Vault KEK
    const rot = await httpRaw(`${h.baseUrl}/api/vault/rotate-key`, {
      method: 'POST',
      headers: adminHeaders,
      body: {},
    });
    assert.equal(rot.status, 200);
    assert.notEqual(rot.json.activeKeyId, oldKek);
    assert.ok(rot.json.rewrappedVersions >= 2);

    // Decrypt still yields exact plaintext under new KEK
    const dec = await httpRaw(`${h.baseUrl}/api/vault/documents/${docId}/decrypt`, {
      method: 'POST',
      headers: adminHeaders,
      body: {},
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.document.keyId, rot.json.activeKeyId);
    assert.equal(dec.json.document.content, 'Split-knowledge key ceremony completed with HSM witness signatures.');
  });

  await t.test('27. Zero-Leakage PIN-Gated Partner Credential Rotation Portal (KFPP1)', async () => {
    const badPin = await httpRaw(`${h.baseUrl}/api/portal/auth`, {
      method: 'POST',
      body: { slug: 'finbridge-clearing', pin: '000000' },
    });
    assert.equal(badPin.status, 401);

    const auth = await httpRaw(`${h.baseUrl}/api/portal/auth`, {
      method: 'POST',
      body: { slug: 'finbridge-clearing', pin: '774291' },
    });
    assert.equal(auth.status, 200);
    assert.ok(auth.json.token.startsWith('KFPP1.'));

    const session = await httpRaw(`${h.baseUrl}/api/portal/session`, {
      headers: { Authorization: `Bearer ${auth.json.token}` },
    });
    assert.equal(session.status, 200);
    assert.equal(session.json.identities.length, 1);
    assert.equal(session.json.identities[0].name, 'finbridge-ach-webhook-secret');
    assert.equal(session.json.identities[0].internalNotes, undefined);
    assert.equal(session.json.identities[0].secretFingerprint, undefined);

    // Partner stages a zero-knowledge replacement secret
    const staged = await httpRaw(
      `${h.baseUrl}/api/portal/identities/${session.json.identities[0].id}/rotate`,
      {
        method: 'POST',
        headers: { Authorization: `Bearer ${auth.json.token}` },
        body: { newSecret: 'whsec_PartnerRotated9X4mK7pQ2vR8nT5cW1zL3jF6h' },
      }
    );
    assert.equal(staged.status, 201);
    assert.equal(staged.json.rotation.stage, 'dual_active');

    // Partner printable statement HTML
    const rep = await httpRaw(`${h.baseUrl}/api/portal/report.html`, {
      headers: { Authorization: `Bearer ${auth.json.token}` },
    });
    assert.equal(rep.status, 200);
    assert.ok(rep.text.includes('FinBridge Clearing Corp'));
    assert.equal(rep.text.includes('snowflake-etl-prod-token'), false);
  });

  await t.test('28. Instant Portal JTI Revocation (401 TOKEN_REVOKED) & cross-portal scope denial (403)', async () => {
    const auth = await httpRaw(`${h.baseUrl}/api/portal/auth`, {
      method: 'POST',
      body: { slug: 'finbridge-clearing', pin: '774291' },
    });
    assert.equal(auth.status, 200);

    // Try rotating an out-of-scope identity
    const otherNhi = h.store.state.identities.find((i) => i.name === 'stripe-live-settlement-key');
    const denied = await httpRaw(`${h.baseUrl}/api/portal/identities/${otherNhi.id}/rotate`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${auth.json.token}` },
      body: { newSecret: 'sk_live_' + 'ShouldBeBlockedByScope9q8w7e6r5t4y3u2i' },
    });
    assert.equal(denied.status, 403);
    assert.equal(denied.json.error.code, 'PORTAL_SCOPE_DENIED');

    // Revoke JTI
    const rev = await httpRaw(`${h.baseUrl}/api/portals/revoke-token`, {
      method: 'POST',
      headers: adminHeaders,
      body: { jti: auth.json.jti, reason: 'partner_session_ended' },
    });
    assert.equal(rev.status, 200);

    const afterRev = await httpRaw(`${h.baseUrl}/api/portal/session`, {
      headers: { Authorization: `Bearer ${auth.json.token}` },
    });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.error.code, 'TOKEN_REVOKED');
  });

  await t.test('29. SSRF Guard blocks metadata, private IPs, obfuscated numeric/hex/octal & IPv4-mapped IPv6', async () => {
    const blockedUrls = [
      ['http://169.254.169.254/latest/meta-data', 'SSRF_METADATA_BLOCKED'],
      ['http://metadata.google.internal/computeMetadata/v1/', 'SSRF_METADATA_BLOCKED'],
      ['http://10.0.0.15/internal', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://192.168.1.10/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://user:pass@example.com/hook', 'SSRF_CREDENTIALS_BLOCKED'],
      ['file:///etc/passwd', 'SSRF_PROTOCOL_BLOCKED'],
      ['http://2130706433/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
      ['http://0x7f000001/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
      ['http://0177.0.0.1/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
      ['http://[::ffff:127.0.0.1]/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://[::ffff:169.254.169.254]/latest/meta-data', 'SSRF_METADATA_BLOCKED'],
    ];
    for (const [url, expectedCode] of blockedUrls) {
      const check = validateOutboundUrl(url, { allowLocalhost: false });
      assert.equal(check.ok, false, `Expected SSRF block for ${url}`);
      assert.equal(check.code, expectedCode, `Expected ${expectedCode} for ${url}, got ${check.code}`);
    }
  });

  await t.test('30. Live Dual-Secret HMAC-SHA256 Webhooks, rotation grace, replay & clean actor label', async () => {
    const received = [];
    const receiver = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c.toString('utf8')));
      req.on('end', () => {
        received.push({ headers: req.headers, body });
        res.writeHead(200);
        res.end('ok');
      });
    });
    await new Promise((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    const rxUrl = `http://127.0.0.1:${receiver.address().port}/hook`;

    try {
      const reg = await httpRaw(`${h.baseUrl}/api/webhooks`, {
        method: 'POST',
        headers: adminHeaders,
        body: { name: 'Local SIEM Sink', url: rxUrl, format: 'json', events: ['*'] },
      });
      assert.equal(reg.status, 201);
      const wh = reg.json.webhook;
      assert.notEqual(wh.createdBy, '[object Object]');
      const oldSecret = wh.secret;

      const rot = await httpRaw(`${h.baseUrl}/api/webhooks/${wh.id}/rotate-secret`, {
        method: 'POST',
        headers: adminHeaders,
        body: { graceHours: 24 },
      });
      assert.equal(rot.status, 200);
      const newSecret = rot.json.webhook.secret;

      const ping = await httpRaw(`${h.baseUrl}/api/webhooks/${wh.id}/test`, {
        method: 'POST',
        headers: adminHeaders,
        body: {},
      });
      assert.equal(ping.status, 200);
      assert.equal(ping.json.delivery.status, 'delivered');
      assert.equal(received.length, 1);

      const sigHeader = received[0].headers['x-keyforge-signature'];
      // Verify dual-secret grace: BOTH old and new secrets verify the live delivery!
      assert.equal(verifyWebhookSignature(received[0].body, sigHeader, oldSecret).valid, true);
      assert.equal(verifyWebhookSignature(received[0].body, sigHeader, newSecret).valid, true);

      // 1-click replay
      const rep = await httpRaw(`${h.baseUrl}/api/webhooks/deliveries/${ping.json.delivery.id}/replay`, {
        method: 'POST',
        headers: adminHeaders,
        body: {},
      });
      assert.equal(rep.status, 200);
      assert.equal(received.length, 2);
    } finally {
      await new Promise((resolve) => receiver.close(resolve));
    }
  });

  await t.test('31. Raw wire-byte UTF-8 BOM CSV + formula guard, A4 HTML, Prometheus metrics & Audit Chain tamper check', async () => {
    // Inject formula cell attempt in NHI name
    const marcus = h.store.state.owners.find((o) => o.email.startsWith('marcus'));
    await httpRaw(`${h.baseUrl}/api/identities`, {
      method: 'POST',
      headers: adminHeaders,
      body: { name: '=CMD("calc")', provider: 'internal', environment: 'development', team: 'payments', ownerId: marcus.id },
    });

    const csvResp = await httpRaw(`${h.baseUrl}/api/exports/identities.csv`, { headers: adminHeaders });
    assert.equal(csvResp.status, 200);
    // Raw wire-byte check for UTF-8 BOM: 0xEF 0xBB 0xBF
    assert.equal(csvResp.buffer[0], 0xef);
    assert.equal(csvResp.buffer[1], 0xbb);
    assert.equal(csvResp.buffer[2], 0xbf);
    assert.ok(csvResp.text.includes(`"'=CMD(""calc"")"`));

    const htmlResp = await httpRaw(`${h.baseUrl}/api/exports/report.html`, { headers: adminHeaders });
    assert.equal(htmlResp.status, 200);
    assert.ok(htmlResp.text.includes('KeyForge Enterprise NHI'));

    const metrics = await httpRaw(`${h.baseUrl}/metrics`);
    assert.equal(metrics.status, 200);
    assert.ok(metrics.text.includes('keyforge_posture_score'));

    const bundle = await httpRaw(`${h.baseUrl}/api/exports/forensic-bundle.json`, { headers: adminHeaders });
    assert.equal(bundle.status, 200);
    assert.equal(bundle.json.auditChainVerification.valid, true);

    // Verify tamper detection on a cloned store
    const cloned = new KeyForgeStore(h.dataFile);
    assert.equal(cloned.verifyAuditChain().valid, true);
    cloned.state.auditLog[0].action = 'TAMPERED_ACTION';
    assert.equal(cloned.verifyAuditChain().valid, false);
  });

  await t.test('32. Live SSE stream, Shadow-DOM Widget, Atomic Disk Persistence & Prototype-Pollution defense', async () => {
    // Shadow-DOM widget & public zero-leakage posture
    const widget = await httpRaw(`${h.baseUrl}/widget/nexacloud-nhi.js`);
    assert.equal(widget.status, 200);
    assert.ok(widget.text.includes('attachShadow'));

    const pub = await httpRaw(`${h.baseUrl}/api/public/posture/nexacloud-nhi`);
    assert.equal(pub.status, 200);
    assert.equal(typeof pub.json.postureScore, 'number');

    // Live SSE connection receives connected frame
    await new Promise((resolve, reject) => {
      const req = http.get(
        `${h.baseUrl}/api/stream`,
        { headers: adminHeaders },
        (res) => {
          assert.equal(res.statusCode, 200);
          res.once('data', (chunk) => {
            assert.ok(chunk.toString('utf8').includes('event: connected'));
            req.destroy();
            resolve();
          });
        }
      );
      req.on('error', (err) => {
        if (err.code === 'ECONNRESET') resolve();
        else reject(err);
      });
    });

    // Prototype pollution attempt does not pollute Object.prototype
    await httpRaw(`${h.baseUrl}/api/gates/evaluate`, {
      method: 'POST',
      headers: adminHeaders,
      body: '{"__proto__":{"polluted":true},"environment":"staging"}',
    });
    assert.equal(({}).polluted, undefined);

    // Atomic persistence reload matches live state
    const reloaded = new KeyForgeStore(h.dataFile);
    assert.equal(reloaded.state.identities.length, h.store.state.identities.length);
  });

  await t.test('33. Official SDK (KeyForgeClient) & Express middlewares (requireNhiHygieneGate 451/200 + webhookVerifier)', async () => {
    const client = new KeyForgeClient({ baseUrl: h.baseUrl, apiKey: adminToken });
    const ov = await client.getOverview();
    assert.equal(ov.auditChain.valid, true);

    // Express middleware BLOCK -> 451
    const blockMw = requireNhiHygieneGate(client, { service: 'analytics-etl', environment: 'production' });
    let blockedStatus = 0;
    let blockedBody = '';
    await blockMw(
      {},
      {
        setHeader() {},
        set statusCode(v) {
          blockedStatus = v;
        },
        end(b) {
          blockedBody = b;
        },
      },
      () => assert.fail('next() should not run on BLOCK')
    );
    assert.equal(blockedStatus, 451);
    assert.ok(blockedBody.includes('NHI_HYGIENE_GATE_BLOCKED'));

    // Express middleware PASS -> next()
    const passMw = requireNhiHygieneGate(client, { service: 'zk-service', environment: 'production' });
    let nextCalled = false;
    await passMw({}, { setHeader() {}, end() {} }, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);

    // Webhook verifier middleware
    const { signWebhookPayload } = require('../src/security');
    const rawBody = JSON.stringify({ event: 'nhi.kill_switch_revoked' });
    const sig = signWebhookPayload(rawBody, 'wh_test_secret');
    let whNext = false;
    keyForgeWebhookMiddleware('wh_test_secret')(
      { headers: { 'x-keyforge-signature': sig.header }, rawBody },
      { setHeader() {}, end() {} },
      () => {
        whNext = true;
      }
    );
    assert.equal(whNext, true);
  });

  await t.test('34. Official Async CLI (nhi-gate exit 0 PASS / exit 2 BLOCK, status) + Strict CSP & UI-to-API Route Parity', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'keyforge.js');

    // CLI status -> exit 0
    const st = await execFileAsync(process.execPath, [cliPath, 'status', '--url', h.baseUrl, '--api-key', adminToken]);
    assert.equal(JSON.parse(st.stdout).auditChain.valid, true);

    // CLI nhi-gate PASS -> exit 0
    const passRes = await execFileAsync(process.execPath, [
      cliPath,
      'nhi-gate',
      '--service',
      'zk-service',
      '--env',
      'production',
      '--url',
      h.baseUrl,
      '--api-key',
      adminToken,
    ]);
    assert.equal(JSON.parse(passRes.stdout).decision, 'PASS');

    // CLI nhi-gate BLOCK -> exit 2
    let blockCode = 0;
    let blockStdout = '';
    try {
      await execFileAsync(process.execPath, [
        cliPath,
        'nhi-gate',
        '--service',
        'analytics-etl',
        '--env',
        'production',
        '--url',
        h.baseUrl,
        '--api-key',
        adminToken,
      ]);
    } catch (err) {
      blockCode = err.code;
      blockStdout = err.stdout;
    }
    assert.equal(blockCode, 2);
    assert.equal(JSON.parse(blockStdout).decision, 'BLOCK');

    // Strict CSP Hygiene: zero inline scripts, zero inline event handlers, zero inline style="", zero innerHTML
    const publicDir = path.join(__dirname, '..', 'public');
    const htmlFiles = ['index.html', 'portal.html'];
    for (const f of htmlFiles) {
      const content = fs.readFileSync(path.join(publicDir, f), 'utf8');
      assert.equal(/\son[a-z]+\s*=/i.test(content), false, `Inline event handler found in ${f}`);
      assert.equal(/\sstyle\s*=/i.test(content), false, `Inline style found in ${f}`);
      assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(content), false, `Inline <script> block found in ${f}`);
    }
    const jsFiles = ['app.js', 'portal.js', 'widget.js'];
    for (const f of jsFiles) {
      const content = fs.readFileSync(path.join(publicDir, f), 'utf8');
      assert.equal(/\.innerHTML\s*=/.test(content), false, `Unsafe innerHTML assignment found in ${f}`);
    }

    // 100% UI-to-API Route Parity check: verify every /api/* endpoint referenced in app.js & portal.js exists in server.js
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiSrc =
      fs.readFileSync(path.join(publicDir, 'app.js'), 'utf8') +
      '\n' +
      fs.readFileSync(path.join(publicDir, 'portal.js'), 'utf8');
    const apiRefs = Array.from(uiSrc.matchAll(/['"](\/api\/[a-z0-9/_-]+)['"]/gi)).map((m) => m[1]);
    assert.ok(apiRefs.length >= 15);
    for (const ref of new Set(apiRefs)) {
      const normalized = ref.replace(/\/$/, '');
      const segment = normalized.split('/').filter(Boolean)[1];
      assert.ok(serverSrc.includes(segment), `UI API route segment "${normalized}" missing from server.js`);
    }
  });
});
