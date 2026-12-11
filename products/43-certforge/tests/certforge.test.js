'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const tls = require('node:tls');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createCertForgeServer } = require('../src/server');
const { DEV_API_KEYS } = require('../src/seed');
const {
  generateX509Certificate,
  inspectPem,
  verifyChain,
  evaluateCertPolicy
} = require('../src/x509-engine');
const { decryptVaultBlob, assertSafeWebhookUrl } = require('../src/security');
const {
  CertForgeClient,
  verifyRotationCertificate,
  verifyChainCertificate,
  verifyExceptionCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireHealthyCertificate,
  certForgeWebhookMiddleware
} = require('../sdk/index');

const DAY_MS = 86400 * 1000;

async function startTestServer(opts = {}) {
  const { server, state, store } = createCertForgeServer({
    dataFile: null,
    allowLoopbackWebhooks: Boolean(opts.allowLoopbackWebhooks),
    allowLoopbackProbe: Boolean(opts.allowLoopbackProbe)
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    server,
    state,
    store,
    baseUrl,
    close: () => new Promise((resolve) => server.close(resolve))
  };
}

test('01. Health check, JWKS Ed25519 keyset, and public posture endpoint', async () => {
  const ctx = await startTestServer();
  try {
    const client = new CertForgeClient({ baseUrl: ctx.baseUrl });
    const health = await client.health();
    assert.equal(health.status, 'ok');
    assert.equal(health.product, 'CertForge');
    assert.equal(health.certificates, 6);

    const jwks = await client.getJwks();
    assert.equal(Array.isArray(jwks.keys), true);
    assert.equal(jwks.keys.length, 1);
    assert.equal(jwks.keys[0].crv, 'Ed25519');
    assert.equal(jwks.keys[0].alg, 'EdDSA');

    const pub = await client.getPublicPosture();
    assert.equal(pub.monitoredCertificates, 6);
    assert.equal(pub.expiredCount, 1);
    assert.equal(pub.auditChainVerified, true);
  } finally {
    await ctx.close();
  }
});

test('02. Seeded workspace summary & deterministic expiry radar buckets', async () => {
  const ctx = await startTestServer();
  try {
    const admin = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.admin });
    const summary = await admin.getSummary();
    assert.equal(summary.posture.counts.total, 6);
    assert.equal(summary.posture.counts.expired, 1);
    assert.equal(summary.posture.counts.critical7d, 1);
    assert.equal(summary.posture.counts.urgent14d, 1);
    assert.equal(summary.posture.counts.warning30d, 1);
    assert.equal(summary.posture.counts.upcoming60d, 1);
    assert.equal(summary.posture.counts.healthy, 1);
    assert.equal(summary.posture.counts.weakCrypto, 1);
    assert.equal(summary.rotationsSummary.awaitingApproval, 1);
    assert.equal(summary.rotationsSummary.completed, 1);
  } finally {
    await ctx.close();
  }
});

test('03. Pure-JS RFC 5280 X.509 generator + native 3-tier CA chain & hostname verification', async () => {
  const now = Date.now();
  const root = generateX509Certificate({
    subject: { C: 'US', O: 'Test PKI', CN: 'Test Root CA' },
    keyType: 'ec-p256',
    notBefore: new Date(now - DAY_MS),
    notAfter: new Date(now + 3650 * DAY_MS),
    isCa: true
  });
  const inter = generateX509Certificate({
    subject: { C: 'US', O: 'Test PKI', CN: 'Test Intermediate CA' },
    issuer: root.subject,
    issuerPrivateKey: root.privateKey,
    issuerSigAlg: root.sigAlg,
    keyType: 'ec-p256',
    notBefore: new Date(now - DAY_MS),
    notAfter: new Date(now + 1825 * DAY_MS),
    isCa: true
  });
  const leaf = generateX509Certificate({
    subject: { C: 'US', O: 'Test Corp', CN: 'payments.example.com' },
    issuer: inter.subject,
    issuerPrivateKey: inter.privateKey,
    issuerSigAlg: inter.sigAlg,
    keyType: 'ec-p256',
    notBefore: new Date(now - DAY_MS),
    notAfter: new Date(now + 120 * DAY_MS),
    sans: ['payments.example.com', 'api.example.com', '203.0.113.10']
  });

  const bundle = `${leaf.pem}\n${inter.pem}\n${root.pem}`;
  const verified = verifyChain(bundle, { hostname: 'api.example.com' });
  assert.equal(verified.valid, true);
  assert.equal(verified.depth, 3);
  assert.equal(verified.hostnameMatch, true);
  assert.equal(verified.leaf.publicKeyAlgorithm, 'ec');
  assert.equal(verified.leaf.publicKeyBits, 256);
  assert.equal(verified.leaf.signatureAlgorithm, 'ecdsa-with-SHA256');
  assert.equal(verified.chainLinks.every((l) => l.issuedMatch && l.signatureVerified), true);

  const wrongHost = verifyChain(bundle, { hostname: 'evil.example.org' });
  assert.equal(wrongHost.valid, false);
  assert.equal(wrongHost.hostnameMatch, false);
});

test('04. Weak-crypto detection: SHA-1 signature, RSA 1024-bit, excessive >398d lifespan & self-signed external', async () => {
  const now = Date.now();
  const weakCert = generateX509Certificate({
    subject: { CN: '*.legacy.example.com', O: 'Legacy' },
    keyType: 'rsa-1024',
    sigAlg: 'rsa-sha1',
    notBefore: new Date(now - 50 * DAY_MS),
    notAfter: new Date(now + 500 * DAY_MS),
    sans: ['*.legacy.example.com']
  });
  const meta = inspectPem(weakCert.pem);
  assert.equal(meta.publicKeyAlgorithm, 'rsa');
  assert.equal(meta.publicKeyBits, 1024);
  assert.equal(meta.signatureAlgorithm, 'sha1WithRSAEncryption');
  assert.equal(meta.weakSignature, true);
  assert.equal(meta.hasWildcardSan, true);

  const ev = evaluateCertPolicy(meta, { category: 'TLS_PUBLIC', environment: 'production' });
  assert.equal(ev.hasCriticalCrypto, true);
  assert.equal(ev.compliant, false);
  assert.equal(ev.grade, 'F');
  const codes = ev.findings.map((f) => f.code);
  assert.ok(codes.includes('WEAK_SIGNATURE_ALGORITHM'));
  assert.ok(codes.includes('WEAK_RSA_KEY_SIZE'));
  assert.ok(codes.includes('EXCESSIVE_VALIDITY_PERIOD'));
  assert.ok(codes.includes('SELF_SIGNED_EXTERNAL_LEAF'));
  assert.ok(codes.includes('WILDCARD_SAN_RISK'));
});

test('05. Live local TLS socket prober against real tls.createServer + SSRF blocking on private probe hosts', async () => {
  const now = Date.now();
  const serverCert = generateX509Certificate({
    subject: { CN: 'localhost', O: 'Live Probe Test' },
    keyType: 'ec-p256',
    notBefore: new Date(now - DAY_MS),
    notAfter: new Date(now + 95 * DAY_MS),
    sans: ['localhost', '127.0.0.1']
  });

  const tlsSrv = tls.createServer({ key: serverCert.privateKeyPem, cert: serverCert.pem }, (sock) => {
    sock.end();
  });
  await new Promise((resolve) => tlsSrv.listen(0, '127.0.0.1', resolve));
  const tlsPort = tlsSrv.address().port;

  const ctx = await startTestServer({ allowLoopbackProbe: true });
  const ctxStrict = await startTestServer({ allowLoopbackProbe: false });
  try {
    const admin = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.admin });
    const res = await admin.probeTls('127.0.0.1', tlsPort, { servername: 'localhost', register: true });
    assert.equal(res.probe.chain.leaf.commonName, 'localhost');
    assert.equal(res.probe.chain.leaf.publicKeyAlgorithm, 'ec');
    assert.ok(res.probe.protocol.startsWith('TLSv1'));
    assert.ok(res.registeredCertificate.id.startsWith('cert_'));

    const strictAdmin = new CertForgeClient({ baseUrl: ctxStrict.baseUrl, apiKey: DEV_API_KEYS.admin });
    await assert.rejects(
      () => strictAdmin.probeTls('169.254.169.254', 443),
      (err) => err.status === 400 && err.code === 'SSRF_BLOCKED'
    );
  } finally {
    await new Promise((resolve) => tlsSrv.close(resolve));
    await ctx.close();
    await ctxStrict.close();
  }
});

test('06. Certificate registration, metadata update & Ed25519 CFCA1 chain verification attestation', async () => {
  const ctx = await startTestServer();
  try {
    const pki = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.pki_lead });
    const created = await pki.registerCertificate({
      generateManaged: true,
      commonName: 'grpc-mesh.cloudpay.internal',
      category: 'MTLS_INTERNAL',
      keyType: 'ed25519',
      validityDays: 120,
      ownerEmail: 'mesh-sre@cloudpay.io'
    });
    assert.equal(created.certificate.commonName, 'grpc-mesh.cloudpay.internal');
    assert.equal(created.certificate.publicKeyAlgorithm, 'ed25519');
    assert.equal(created.certificate.expiryTier, 'HEALTHY');

    const updated = await pki.updateCertificate(created.certificate.id, { ownerEmail: 'platform@cloudpay.io' });
    assert.equal(updated.certificate.ownerEmail, 'platform@cloudpay.io');

    const verified = await pki.verifyCertificateChain('cert_gateway_tls', 'api.cloudpay.io');
    assert.equal(verified.chain.valid, true);
    assert.equal(verified.chain.hostnameMatch, true);
    const jwks = await pki.getJwks();
    const offline = verifyChainCertificate(verified.attestation.certificate, jwks);
    assert.equal(offline.valid, true);
    assert.equal(offline.payload.certId, 'cert_gateway_tls');
    assert.equal(offline.payload.chainValid, true);
  } finally {
    await ctx.close();
  }
});

test('07. Transitive Outage Blast-Radius Graph (BFS downstream impact & SPOF)', async () => {
  const ctx = await startTestServer();
  try {
    const admin = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.admin });
    const { blastRadius } = await admin.getBlastRadius('cert_mtls_ledger');
    // Direct: svc_core_ledger ($42,000) -> Transitive: svc_payment_gw ($35,000) + svc_settlement_engine ($14,500)
    assert.equal(blastRadius.directCount, 1);
    assert.equal(blastRadius.transitiveCount, 2);
    assert.equal(blastRadius.totalAffectedServices, 3);
    assert.equal(blastRadius.totalHourlyImpactUsd, 91500);
    assert.equal(blastRadius.singlePointOfFailure, true);
    assert.equal(blastRadius.impactLevel, 'CATASTROPHIC');

    // Add a new downstream service depending on svc_payment_gw (hop distance 2)
    await admin.createService({
      id: 'svc_mobile_checkout',
      name: 'Mobile Checkout SDK Edge',
      tier: 'TIER_1_HIGH',
      hourlyImpactUsd: 8500,
      activeCustomers: 500,
      dependsOnServiceIds: ['svc_payment_gw']
    });
    const updated = await admin.getBlastRadius('cert_mtls_ledger');
    assert.equal(updated.blastRadius.totalAffectedServices, 4);
    assert.equal(updated.blastRadius.maxPropagationDepth, 2);
    assert.equal(updated.blastRadius.totalHourlyImpactUsd, 100000);
  } finally {
    await ctx.close();
  }
});

test('08. Priority Rotation Queue ranks highest Blast-Radius x Urgency certs first', async () => {
  const ctx = await startTestServer();
  try {
    const admin = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.admin });
    const { priorityQueue } = await admin.getPriorityQueue();
    assert.equal(priorityQueue.length, 6);
    assert.ok(priorityQueue[0].priorityScore >= priorityQueue[1].priorityScore);
    const healthyRow = priorityQueue.find((r) => r.certId === 'cert_gateway_tls');
    const criticalRow = priorityQueue.find((r) => r.certId === 'cert_mtls_ledger');
    assert.ok(criticalRow.priorityScore > healthyRow.priorityScore);
  } finally {
    await ctx.close();
  }
});

test('09. Rotation Runbook initiation, category checklist completion & PEM staging', async () => {
  const ctx = await startTestServer();
  try {
    const sre = new CertForgeClient({
      baseUrl: ctx.baseUrl,
      apiKey: DEV_API_KEYS.sre_owner,
      actorEmail: 'iam-sre@cloudpay.io'
    });
    const { rotation } = await sre.initiateRotation({
      certId: 'cert_saml_idp',
      notes: 'Annual SAML 2.0 IdP signing cert rotation'
    });
    assert.equal(rotation.status, 'IN_PROGRESS');
    assert.equal(rotation.steps.length, 5);
    assert.ok(rotation.steps[0].title.includes('SAML 2.0'));

    const stepped = await sre.completeRotationStep(rotation.id, 1);
    assert.equal(stepped.rotation.steps[0].completed, true);

    const freshPem = generateX509Certificate({
      subject: { C: 'US', O: 'CloudPay Inc.', CN: 'sso.cloudpay.io' },
      keyType: 'rsa-2048',
      notBefore: new Date(Date.now() - DAY_MS),
      notAfter: new Date(Date.now() + 365 * DAY_MS),
      sans: ['sso.cloudpay.io']
    }).pem;

    const staged = await sre.stageRotationPem(rotation.id, freshPem);
    assert.equal(staged.rotation.status, 'AWAITING_APPROVAL');
    assert.equal(staged.rotation.stagedInspection.commonName, 'sso.cloudpay.io');
  } finally {
    await ctx.close();
  }
});

test('10. Rotation staging rejects identical fingerprint, expired PEM, and weak SHA-1/RSA-1024 PEM', async () => {
  const ctx = await startTestServer();
  try {
    const sre = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.sre_owner, actorEmail: 'sre@cloudpay.io' });
    const { certificate } = await sre.getCertificate('cert_saml_idp');
    const { rotation } = await sre.initiateRotation({ certId: 'cert_saml_idp' });

    // Same fingerprint
    await assert.rejects(
      () => sre.stageRotationPem(rotation.id, certificate.pem),
      (err) => err.status === 400 && err.code === 'SAME_CERTIFICATE_FINGERPRINT'
    );

    // Expired PEM
    const expiredPem = generateX509Certificate({
      subject: { CN: 'sso.cloudpay.io' },
      notBefore: new Date(Date.now() - 10 * DAY_MS),
      notAfter: new Date(Date.now() - DAY_MS)
    }).pem;
    await assert.rejects(
      () => sre.stageRotationPem(rotation.id, expiredPem),
      (err) => err.status === 400 && err.code === 'REPLACEMENT_CERT_EXPIRED'
    );

    // Weak SHA-1 / RSA-1024 PEM
    const weakPem = generateX509Certificate({
      subject: { CN: 'sso.cloudpay.io' },
      keyType: 'rsa-1024',
      sigAlg: 'rsa-sha1',
      notBefore: new Date(Date.now() - DAY_MS),
      notAfter: new Date(Date.now() + 180 * DAY_MS)
    }).pem;
    await assert.rejects(
      () => sre.stageRotationPem(rotation.id, weakPem),
      (err) => err.status === 422 && err.code === 'WEAK_CRYPTO_REJECTED'
    );
  } finally {
    await ctx.close();
  }
});

test('11. Strict Dual-Control Segregation of Duties blocks self-approval (409 SELF_APPROVAL_FORBIDDEN)', async () => {
  const ctx = await startTestServer();
  try {
    // Seeded rot_seed_mtls_02 was initiated & staged by core-ledger@cloudpay.io
    const sameActorPki = new CertForgeClient({
      baseUrl: ctx.baseUrl,
      apiKey: DEV_API_KEYS.pki_lead,
      actorEmail: 'core-ledger@cloudpay.io'
    });
    await assert.rejects(
      () => sameActorPki.approveRotation('rot_seed_mtls_02', 'Trying self-approval'),
      (err) => err.status === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
    );
  } finally {
    await ctx.close();
  }
});

test('12. Dual-Control Rotation Approval executes atomic cutover, updates history & signs Ed25519 CFRC1', async () => {
  const ctx = await startTestServer();
  try {
    const pki = new CertForgeClient({
      baseUrl: ctx.baseUrl,
      apiKey: DEV_API_KEYS.pki_lead,
      actorEmail: 'pki-approver@cloudpay.io'
    });
    const before = await pki.getCertificate('cert_mtls_ledger');
    assert.equal(before.certificate.expiryTier, 'CRITICAL_7D');

    const approved = await pki.approveRotation('rot_seed_mtls_02', 'Verified mesh canary cutover');
    assert.equal(approved.rotation.status, 'COMPLETED');
    assert.equal(approved.certificate.expiryTier, 'HEALTHY');
    assert.notEqual(approved.certificate.fingerprint256, before.certificate.fingerprint256);
    assert.equal(approved.certificate.rotationHistory.length, 1);
    assert.equal(approved.certificate.rotationHistory[0].supersededFingerprint256, before.certificate.fingerprint256);

    const jwks = await pki.getJwks();
    const verified = verifyRotationCertificate(approved.attestation.certificate, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.dualControlVerified, true);
    assert.equal(verified.payload.approvedBy, 'pki-approver@cloudpay.io');
    assert.equal(verified.payload.newFingerprint256, approved.certificate.fingerprint256);
  } finally {
    await ctx.close();
  }
});

test('13. Zero-Downtime Dual-Key Ed25519 JWKS Rotation keeps old and new certificates offline-verifiable', async () => {
  const ctx = await startTestServer();
  try {
    const admin = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.admin });
    const { rotations } = await admin.listRotations();
    const oldCert = rotations.find((r) => r.id === 'rot_seed_gateway_01').rotationCertificate;

    const rotRes = await admin.rotateEd25519Key();
    assert.equal(rotRes.totalKeysInJwks, 2);

    const snap = await admin.createPostureSnapshot();
    const jwks = await admin.getJwks();
    assert.equal(jwks.keys.length, 2);

    const verifyOld = verifyRotationCertificate(oldCert, jwks);
    const verifyNew = verifyPostureCertificate(snap.snapshot.certificate, jwks);
    assert.equal(verifyOld.valid, true);
    assert.equal(verifyNew.valid, true);
    assert.notEqual(verifyOld.kid, verifyNew.kid);
  } finally {
    await ctx.close();
  }
});

test('14. AES-256-GCM AAD-Bound Vault: store, mandatory decrypt reason, decrypt & AAD tamper detection', async () => {
  const ctx = await startTestServer();
  try {
    const pki = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.pki_lead });
    const secretContent = '-----BEGIN CERTIFICATE REQUEST-----\nMIIBYTCCAQ...\n-----END CERTIFICATE REQUEST-----';
    const stored = await pki.storeVault({
      certId: 'cert_saml_idp',
      artifactType: 'CSR_PEM',
      label: 'SAML IdP 2026 Renewal CSR',
      content: secretContent
    });
    assert.ok(stored.artifact.id.startsWith('vlt_'));

    await assert.rejects(
      () => pki.decryptVault(stored.artifact.id, ''),
      (err) => err.status === 400 && err.code === 'DECRYPT_REASON_REQUIRED'
    );

    const dec = await pki.decryptVault(stored.artifact.id, 'ca_submission_ticket_992');
    assert.equal(dec.artifact.content, secretContent);
    assert.equal(dec.artifact.decryptCount, 1);

    // Direct AAD mismatch tamper test
    const rawRec = ctx.state.vaultArtifacts.find((a) => a.id === stored.artifact.id);
    assert.throws(() => decryptVaultBlob(rawRec.envelope, ctx.state.vaultKeys, 'tampered:aad:context'));
  } finally {
    await ctx.close();
  }
});

test('15. Zero-Downtime Vault KEK Rotation re-wraps all artifacts cleanly', async () => {
  const ctx = await startTestServer();
  try {
    const admin = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.admin });
    const before = await admin.listVault();
    const oldKid = before.activeVaultKid;

    const rot = await admin.rotateVaultKey();
    assert.notEqual(rot.newKid, oldKid);
    assert.equal(rot.rewrappedArtifacts, before.artifacts.length);

    const after = await admin.listVault();
    assert.equal(after.activeVaultKid, rot.newKid);
    assert.equal(after.artifacts[0].kid, rot.newKid);

    const dec = await admin.decryptVault(after.artifacts[0].id, 'post_kek_rotation_check');
    assert.ok(dec.artifact.content.includes('BEGIN CERTIFICATE'));
  } finally {
    await ctx.close();
  }
});

test('16. Crypto Policy Exception Waiver (CFEX1): SoD enforcement, Ed25519 signature & gate interaction', async () => {
  const ctx = await startTestServer();
  try {
    const sre = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.sre_owner, actorEmail: 'billing-sre@cloudpay.io' });
    const secops = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.secops, actorEmail: 'ciso@cloudpay.io' });
    const sameActorSec = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.secops, actorEmail: 'billing-sre@cloudpay.io' });

    const beforeGate = await sre.evaluateHealthGate({ certId: 'cert_legacy_portal', minDaysRemaining: 14 });
    assert.equal(beforeGate.decision, 'BLOCK');

    const { waiver } = await sre.requestWaiver({
      certId: 'cert_legacy_portal',
      findingCode: 'WEAK_SIGNATURE_ALGORITHM',
      justification: 'Legacy mainframe client migration scheduled in 21 days',
      expiresInDays: 30
    });
    assert.equal(waiver.status, 'PENDING');

    // SoD self-approval blocked
    await assert.rejects(
      () => sameActorSec.decideWaiver(waiver.id, 'APPROVE'),
      (err) => err.status === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
    );

    const approved = await secops.decideWaiver(waiver.id, 'APPROVE');
    assert.equal(approved.waiver.status, 'APPROVED');
    const jwks = await secops.getJwks();
    const verified = verifyExceptionCertificate(approved.waiver.waiverCertificate, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.certId, 'cert_legacy_portal');

    // Now gate allows legacy portal while time-boxed waiver is active (45d remaining > 14d)
    const afterGate = await sre.evaluateHealthGate({ certId: 'cert_legacy_portal', minDaysRemaining: 14 });
    assert.equal(afterGate.decision, 'ALLOW');
  } finally {
    await ctx.close();
  }
});

test('17. SOC2 CC6.7 / PCI-DSS 4.0 Compliance Matrix & Signed CFPS1 Posture Snapshot', async () => {
  const ctx = await startTestServer();
  try {
    const admin = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.admin });
    const comp = await admin.getCompliance();
    assert.equal(comp.posture.controls.length, 8);
    assert.ok(comp.posture.controls.some((c) => c.framework === 'SOC2 CC6.7'));
    assert.ok(comp.posture.controls.some((c) => c.framework === 'PCI-DSS 4.0 Req 4.2.1'));

    const { snapshot } = await admin.createPostureSnapshot();
    const jwks = await admin.getJwks();
    const verified = verifyPostureCertificate(snapshot.certificate, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.readinessScore, comp.posture.readinessScore);
  } finally {
    await ctx.close();
  }
});

test('18. CI/CD Health Gate ALLOW vs BLOCK across healthy, expiring, expired & service-bound certs', async () => {
  const ctx = await startTestServer();
  try {
    const sre = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.sre_owner });
    const okGate = await sre.evaluateHealthGate({ certId: 'cert_gateway_tls', minDaysRemaining: 14 });
    assert.equal(okGate.decision, 'ALLOW');

    const expiringGate = await sre.evaluateHealthGate({ serviceId: 'svc_core_ledger', minDaysRemaining: 14 });
    assert.equal(expiringGate.decision, 'BLOCK');
    assert.ok(expiringGate.blockingReasons[0].includes('cert_mtls_ledger'));

    const expiredGate = await sre.evaluateHealthGate({ certId: 'cert_codesign_cli', minDaysRemaining: 7 });
    assert.equal(expiredGate.decision, 'BLOCK');
    assert.ok(expiredGate.blockingReasons[0].includes('EXPIRED'));
  } finally {
    await ctx.close();
  }
});

test('19. Express Middlewares: requireHealthyCertificate & certForgeWebhookMiddleware', async () => {
  const ctx = await startTestServer();
  try {
    const client = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.sre_owner });

    // Blocked middleware
    const blockMw = requireHealthyCertificate(client, { certId: 'cert_codesign_cli', minDaysRemaining: 14 });
    let endedBody = null;
    const mockResBlock = {
      statusCode: 200,
      headers: {},
      setHeader(k, v) { this.headers[k] = v; },
      end(b) { endedBody = JSON.parse(b); }
    };
    let nextCalled = false;
    await blockMw({}, mockResBlock, () => { nextCalled = true; });
    assert.equal(nextCalled, false);
    assert.equal(mockResBlock.statusCode, 503);
    assert.equal(endedBody.code, 'CERTFORGE_HEALTH_GATE_BLOCKED');

    // Allowed middleware
    const allowMw = requireHealthyCertificate(client, { certId: 'cert_gateway_tls', minDaysRemaining: 14 });
    const reqAllow = {};
    await allowMw(reqAllow, {}, () => { nextCalled = true; });
    assert.equal(nextCalled, true);
    assert.equal(reqAllow.certForgeGate.decision, 'ALLOW');

    // Webhook middleware
    const whMw = certForgeWebhookMiddleware('test_secret_123');
    const mockResWh = { statusCode: 200, setHeader() {}, end() {} };
    let whNext = false;
    whMw({ rawBody: '{}', headers: {} }, mockResWh, () => { whNext = true; });
    assert.equal(whNext, false);
    assert.equal(mockResWh.statusCode, 401);
  } finally {
    await ctx.close();
  }
});

test('20. Expiry Radar Sweep with 24h alert cooldown suppression and force override', async () => {
  const ctx = await startTestServer();
  try {
    const pki = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.pki_lead });
    const first = await pki.runSweep();
    assert.equal(first.alertsTriggered, 5); // 5 non-healthy certs
    assert.equal(first.suppressedCount, 0);

    const second = await pki.runSweep();
    assert.equal(second.alertsTriggered, 0);
    assert.equal(second.suppressedCount, 5);

    const forced = await pki.runSweep({ force: true });
    assert.equal(forced.alertsTriggered, 5);
    assert.equal(forced.suppressedCount, 0);
  } finally {
    await ctx.close();
  }
});

test('21. Zero-Leakage PIN-Gated Partner Rotation Portal (CFPP1): strict DTO isolation & wrong-PIN defense', async () => {
  const ctx = await startTestServer();
  try {
    const pki = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.pki_lead });
    const anon = new CertForgeClient({ baseUrl: ctx.baseUrl });
    const { portal } = await pki.mintPortal({
      certId: 'cert_partner_webhook',
      partnerName: 'Acme Clearing Bank',
      partnerEmail: 'certs@acmebank.example',
      pin: '8821'
    });

    await assert.rejects(
      () => anon.unlockPortal(portal.token, '0000'),
      (err) => err.status === 403 && err.code === 'INVALID_PIN'
    );

    const unlocked = await anon.unlockPortal(portal.token, '8821');
    assert.equal(unlocked.certificate.certId, 'cert_partner_webhook');
    assert.equal(unlocked.certificate.commonName, 'webhooks.partnerbank.com');
    assert.ok(unlocked.certificate.publicPem.includes('BEGIN CERTIFICATE'));

    // Assert ZERO internal leakage
    const serialized = JSON.stringify(unlocked);
    assert.equal(serialized.includes('hourlyImpactUsd'), false);
    assert.equal(serialized.includes('svc_core_ledger'), false);
    assert.equal(serialized.includes('auditLog'), false);
    assert.equal(serialized.includes('vaultArtifacts'), false);
    assert.equal(serialized.includes('cert_mtls_ledger'), false);
  } finally {
    await ctx.close();
  }
});

test('22. Partner Portal PEM submission validation & instant JTI revocation', async () => {
  const ctx = await startTestServer();
  try {
    const pki = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.pki_lead });
    const anon = new CertForgeClient({ baseUrl: ctx.baseUrl });
    const { portal } = await pki.mintPortal({
      certId: 'cert_partner_webhook',
      partnerName: 'Global Clearing',
      pin: '7744'
    });

    // Weak cert rejected
    const weakPem = generateX509Certificate({
      subject: { CN: 'webhooks.partnerbank.com' },
      keyType: 'rsa-1024',
      sigAlg: 'rsa-sha1',
      notBefore: new Date(Date.now() - DAY_MS),
      notAfter: new Date(Date.now() + 90 * DAY_MS)
    }).pem;
    await assert.rejects(
      () => anon.submitPortalPem(portal.token, '7744', weakPem, 'weak test'),
      (err) => err.status === 422 && err.code === 'PARTNER_PEM_REJECTED'
    );

    // Valid strong cert accepted
    const goodPem = generateX509Certificate({
      subject: { CN: 'webhooks.partnerbank.com' },
      keyType: 'ec-p256',
      notBefore: new Date(Date.now() - DAY_MS),
      notAfter: new Date(Date.now() + 180 * DAY_MS),
      sans: ['webhooks.partnerbank.com']
    }).pem;
    const sub = await anon.submitPortalPem(portal.token, '7744', goodPem, 'Ready for Friday cutover');
    assert.equal(sub.status, 'RECEIVED_FOR_PKI_REVIEW');

    // Revoke JTI immediately blocks further access
    await pki.revokePortal(portal.jti);
    await assert.rejects(
      () => anon.unlockPortal(portal.token, '7744'),
      (err) => err.status === 401 && err.code === 'TOKEN_REVOKED'
    );
  } finally {
    await ctx.close();
  }
});

test('23. SSRF Webhook Defense blocks loopback, RFC1918, IPv6, mapped-IPv4, cloud metadata & credentials', async () => {
  const blockedUrls = [
    ['http://localhost:8080/hook', 'Forbidden internal/metadata host'],
    ['http://127.0.0.1:9000/hook', 'Private or reserved IPv4'],
    ['http://169.254.169.254/latest/meta-data/', 'Forbidden internal/metadata host'],
    ['http://10.0.0.5/hook', 'Private or reserved IPv4'],
    ['http://192.168.1.1/hook', 'Private or reserved IPv4'],
    ['http://172.16.0.1/hook', 'Private or reserved IPv4'],
    ['http://[::1]/hook', 'Private or link-local IPv6'],
    ['http://[::ffff:127.0.0.1]/hook', 'IPv4-mapped'],
    ['http://metadata.google.internal/computeMetadata', 'Forbidden internal/metadata host'],
    ['file:///etc/passwd', 'Only http and https'],
    ['https://user:pass@alerts.example.com/hook', 'Embedded credentials']
  ];

  for (const [badUrl, expectedMsg] of blockedUrls) {
    assert.throws(
      () => assertSafeWebhookUrl(badUrl, { allowLoopback: false }),
      (err) => err.message.startsWith('SSRF_BLOCKED:') && err.message.includes(expectedMsg),
      `Expected SSRF block with "${expectedMsg}" for ${badUrl}`
    );
  }

  const ctx = await startTestServer({ allowLoopbackWebhooks: false });
  try {
    const admin = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.admin });
    await assert.rejects(
      () => admin.registerWebhook({ url: 'http://169.254.169.254/latest/meta-data/' }),
      (err) => err.status === 400 && err.code === 'SSRF_BLOCKED'
    );
  } finally {
    await ctx.close();
  }
});

test('24. Dual-Secret HMAC Webhook Delivery & Zero-Downtime Secret Rotation', async () => {
  const received = [];
  const receiver = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({ headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
      res.writeHead(200);
      res.end('ok');
    });
  });
  await new Promise((resolve) => receiver.listen(0, '127.0.0.1', resolve));
  const whUrl = `http://127.0.0.1:${receiver.address().port}/hook`;

  const ctx = await startTestServer({ allowLoopbackWebhooks: true });
  try {
    const admin = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.admin });
    const { webhook } = await admin.registerWebhook({ url: whUrl, events: ['*'] });
    const oldSecret = webhook.secret;

    const rotated = await admin.rotateWebhookSecret(webhook.id, { graceHours: 24 });
    const newSecret = rotated.secret;
    assert.notEqual(newSecret, oldSecret);

    const testRes = await admin.testWebhook(webhook.id);
    assert.equal(testRes.delivery.ok, true);
    assert.equal(received.length, 1);

    const checkPrimary = verifyWebhookSignature(received[0].body, received[0].headers, newSecret);
    const checkSecondary = verifyWebhookSignature(received[0].body, received[0].headers, oldSecret);
    assert.equal(checkPrimary.valid, true);
    assert.equal(checkPrimary.matched, 'primary');
    assert.equal(checkSecondary.valid, true);
    assert.equal(checkSecondary.matched, 'secondary');

    await admin.deleteWebhook(webhook.id);
  } finally {
    await new Promise((resolve) => receiver.close(resolve));
    await ctx.close();
  }
});

test('25. RBAC Enforcement across 6 roles & Admin API key creation', async () => {
  const ctx = await startTestServer();
  try {
    const observer = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.observer });
    const sre = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.sre_owner });
    const auditor = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.auditor });
    const admin = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.admin });

    await assert.rejects(() => observer.runSweep(), (e) => e.status === 403);
    await assert.rejects(() => observer.exportCertificatesCsv(), (e) => e.status === 403);
    await assert.rejects(() => sre.approveRotation('rot_seed_mtls_02'), (e) => e.status === 403);
    await assert.rejects(() => sre.rotateEd25519Key(), (e) => e.status === 403);

    const audCheck = await auditor.verifyAudit();
    assert.equal(audCheck.valid, true);

    const { apiKey } = await admin.createApiKey({ name: 'CI Pipeline Key', role: 'sre_owner' });
    assert.ok(apiKey.rawKey.startsWith('cf_sre_'));
    const ciClient = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: apiKey.rawKey });
    const gate = await ciClient.evaluateHealthGate({ certId: 'cert_gateway_tls' });
    assert.equal(gate.decision, 'ALLOW');
  } finally {
    await ctx.close();
  }
});

test('26. Prototype Pollution Defense strips __proto__, constructor, prototype from payloads', async () => {
  const ctx = await startTestServer();
  try {
    const res = await fetch(`${ctx.baseUrl}/api/services`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': DEV_API_KEYS.admin },
      body: '{"name":"Safe Service","__proto__":{"polluted":true},"constructor":{"prototype":{"pwn":1}}}'
    });
    assert.equal(res.status, 201);
    assert.equal(({}).polluted, undefined);
    assert.equal(({}).pwn, undefined);
  } finally {
    await ctx.close();
  }
});

test('27. UTF-8 BOM Formula-Safe CSV Exports + XSS-Safe A4 Audit Pack HTML + Compliance JSON', async () => {
  const ctx = await startTestServer();
  try {
    const admin = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.admin });
    // Inject formula & XSS characters into an ownerEmail to verify neutralization
    await admin.updateCertificate('cert_gateway_tls', { ownerEmail: '=HYPERLINK("http://evil")<script>alert(1)</script>' });

    const csv = await admin.exportCertificatesCsv();
    assert.equal(csv.charCodeAt(0), 0xFEFF, 'SDK CSV must preserve UTF-8 BOM');
    assert.ok(csv.includes('"\'=HYPERLINK(""http://evil"")'), 'Formula cell must be prefixed with single quote');

    // Verify raw wire bytes start with 0xEF 0xBB 0xBF
    const rawRes = await fetch(`${ctx.baseUrl}/api/exports/blast-radius.csv`, {
      headers: { 'X-API-Key': DEV_API_KEYS.auditor }
    });
    const rawBytes = Buffer.from(await rawRes.arrayBuffer());
    assert.deepEqual([...rawBytes.subarray(0, 3)], [0xEF, 0xBB, 0xBF]);

    const rotCsv = await admin.exportRotationsCsv();
    assert.equal(rotCsv.charCodeAt(0), 0xFEFF);
    const audCsv = await admin.exportAuditCsv();
    assert.equal(audCsv.charCodeAt(0), 0xFEFF);

    const html = await admin.getAuditPackHtml();
    assert.ok(html.includes('CertForge — PKI'));
    assert.equal(html.includes('<script>alert(1)</script>'), false);

    const json = await admin.exportComplianceJson();
    assert.ok(json.standard.includes('SOC2 CC6.7'));
  } finally {
    await ctx.close();
  }
});

test('28. SHA-256 Tamper-Evident Audit Chain Integrity Verification & Tamper Detection', async () => {
  const ctx = await startTestServer();
  try {
    const admin = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.admin });
    const ok = await admin.verifyAudit();
    assert.equal(ok.valid, true);
    assert.ok(ok.checked >= 1);

    // Tamper with an audit entry directly in state and confirm detection
    ctx.state.auditLog[0].actor = 'tampered_attacker';
    const broken = await admin.verifyAudit();
    assert.equal(broken.valid, false);
    assert.equal(broken.brokenAtSeq, 1);
  } finally {
    await ctx.close();
  }
});

test('29. Real-Time SSE Event Stream delivers connected and live radar.sweep events', async () => {
  const ctx = await startTestServer();
  try {
    const controller = new AbortController();
    const ssePromise = (async () => {
      const res = await fetch(`${ctx.baseUrl}/api/events`, {
        headers: { 'X-API-Key': DEV_API_KEYS.admin },
        signal: controller.signal
      });
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = '';
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        if (buf.includes('event: connected') && buf.includes('event: radar.sweep')) {
          controller.abort();
          return buf;
        }
      }
      return buf;
    })();

    // Give SSE connection a moment, then trigger sweep
    await new Promise((r) => setTimeout(r, 80));
    const admin = new CertForgeClient({ baseUrl: ctx.baseUrl, apiKey: DEV_API_KEYS.admin });
    await admin.runSweep({ force: true });

    let streamText = '';
    try { streamText = await ssePromise; } catch { /* AbortError after match */ }
    assert.ok(streamText.includes('event: connected'));
    assert.ok(streamText.includes('event: radar.sweep'));
  } finally {
    await ctx.close();
  }
});

test('30. Official Async CLI (health, summary, inspect, health-gate 0/2) + Static UI & Strict CSP Hygiene', async () => {
  const ctx = await startTestServer();
  const tmpPem = path.join(os.tmpdir(), `certforge-cli-test-${Date.now()}.pem`);
  try {
    const cliPath = path.join(__dirname, '..', 'bin', 'certforge.js');
    const generated = generateX509Certificate({
      subject: { CN: 'cli-test.cloudpay.io', O: 'CLI' },
      keyType: 'ec-p256',
      notBefore: new Date(Date.now() - DAY_MS),
      notAfter: new Date(Date.now() + 90 * DAY_MS),
      sans: ['cli-test.cloudpay.io']
    });
    fs.writeFileSync(tmpPem, generated.pem, 'utf8');

    const { stdout: sumOut } = await execFileAsync(process.execPath, [
      cliPath, 'summary', '--url', ctx.baseUrl, '--key', DEV_API_KEYS.admin
    ]);
    assert.ok(sumOut.includes('Readiness:'));

    const { stdout: inspOut } = await execFileAsync(process.execPath, [
      cliPath, 'inspect', '--pem', tmpPem, '--host', 'cli-test.cloudpay.io', '--url', ctx.baseUrl, '--key', DEV_API_KEYS.admin
    ]);
    const inspJson = JSON.parse(inspOut);
    assert.equal(inspJson.chain.valid, true);
    assert.equal(inspJson.chain.hostnameMatch, true);

    // health-gate ALLOW exits 0
    const { stdout: allowOut } = await execFileAsync(process.execPath, [
      cliPath, 'health-gate', '--cert', 'cert_gateway_tls', '--min-days', '14', '--url', ctx.baseUrl, '--key', DEV_API_KEYS.sre_owner
    ]);
    assert.equal(JSON.parse(allowOut).decision, 'ALLOW');

    // health-gate BLOCK exits 2
    await assert.rejects(
      () => execFileAsync(process.execPath, [
        cliPath, 'health-gate', '--cert', 'cert_codesign_cli', '--min-days', '14', '--url', ctx.baseUrl, '--key', DEV_API_KEYS.sre_owner
      ]),
      (err) => err.code === 2
    );

    // Static UI & Strict CSP hygiene check
    for (const uiPath of ['/', '/portal']) {
      const uiRes = await fetch(`${ctx.baseUrl}${uiPath}`);
      assert.equal(uiRes.status, 200);
      const csp = uiRes.headers.get('content-security-policy') || '';
      assert.ok(csp.includes("script-src 'self'"));
      assert.ok(csp.includes("style-src 'self'"));
      const html = await uiRes.text();
      assert.equal(/<script[^>]*>[^<]+<\/script>/i.test(html), false, `${uiPath} must have zero inline script blocks`);
      assert.equal(/\son\w+\s*=/i.test(html), false, `${uiPath} must have zero inline event handlers`);
      assert.equal(/\sstyle\s*=/i.test(html), false, `${uiPath} must have zero inline style attributes`);
    }
    const widgetRes = await fetch(`${ctx.baseUrl}/widget.js`);
    assert.equal(widgetRes.status, 200);
    assert.ok((await widgetRes.text()).includes('attachShadow'));
  } finally {
    if (fs.existsSync(tmpPem)) fs.unlinkSync(tmpPem);
    await ctx.close();
  }
});
