'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFile } = require('node:child_process');

function runCliAsync(args) {
  return new Promise((resolve) => {
    execFile(process.execPath, args, { encoding: 'utf8' }, (err, stdout, stderr) => {
      resolve({
        code: err ? (typeof err.code === 'number' ? err.code : 1) : 0,
        stdout: stdout || '',
        stderr: stderr || '',
      });
    });
  });
}

const { createServer, STRICT_CSP } = require('../src/server');
const { splitSecretShamir, combineSecretShamir } = require('../src/vault-engine');
const { sha256Hex, validateOutboundUrl } = require('../src/security');
const {
  EscrowForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  requireEscrowReadiness,
  escrowForgeWebhookMiddleware,
} = require('../sdk');

async function bootTestServer(opts = {}) {
  const { server, store, sseHub, seedResult } = createServer({
    seedDemo: true,
    allowLocalhostWebhooks: true,
    ...opts,
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    server,
    store,
    sseHub,
    seedResult,
    baseUrl,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

function makeClient(baseUrl, apiKey, actorId = null) {
  return new EscrowForgeClient({ baseUrl, apiKey, actorId });
}

test('01. Health, public summary, and seeded enterprise workspace bootstrap', async () => {
  const ctx = await bootTestServer();
  try {
    const anon = makeClient(ctx.baseUrl, '');
    const h = await anon.health();
    assert.equal(h.status, 200);
    assert.equal(h.data.service, 'escrowforge');
    assert.equal(h.data.agreements, 2);

    const pub = await anon.publicSummary();
    assert.equal(pub.status, 200);
    assert.equal(pub.data.product, 'EscrowForge');
    assert.equal(pub.data.verdict, 'ALLOW');
    assert.equal(pub.data.readinessScore, 100);
    assert.equal(pub.data.splitCustodyProtected, true);
  } finally {
    await ctx.close();
  }
});

test('02. Pure-JS GF(256) Shamir 2-of-3 & 3-of-5 Secret Sharing cryptographic reconstruction', () => {
  const secret = Buffer.from('0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', 'hex');
  const shares2of3 = splitSecretShamir(secret, 2, 3);
  assert.equal(shares2of3.length, 3);
  // Any 2-of-3 combination reconstructs exact 32-byte key
  assert.deepEqual(combineSecretShamir([shares2of3[0].shareToken, shares2of3[1].shareToken]), secret);
  assert.deepEqual(combineSecretShamir([shares2of3[0].shareToken, shares2of3[2].shareToken]), secret);
  assert.deepEqual(combineSecretShamir([shares2of3[1].shareToken, shares2of3[2].shareToken]), secret);

  const shares3of5 = splitSecretShamir(secret, 3, 5);
  assert.deepEqual(
    combineSecretShamir([shares3of5[0].shareToken, shares3of5[2].shareToken, shares3of5[4].shareToken]),
    secret
  );
  // Only 2 shares of a 3-of-5 scheme must NOT reconstruct the secret
  const wrong = combineSecretShamir([shares3of5[0].shareToken, shares3of5[1].shareToken]);
  assert.notDeepEqual(wrong, secret);
});

test('03. Agreement static policy linter rejects unsafe escrow specs and enforces creation gate', async () => {
  const ctx = await bootTestServer();
  try {
    const admin = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.admin);
    const badSpec = {
      name: 'X',
      depositorName: '',
      applicationName: 'Pay',
      depositCadenceDays: 2,
      disputeWindowDays: 1,
      releaseTriggers: [],
      splitCustody: true,
      splitThreshold: 4,
      splitTotalShares: 2,
    };
    const lint = await admin.lintAgreement(badSpec);
    assert.equal(lint.status, 200);
    assert.equal(lint.data.valid, false);
    const codes = lint.data.errors.map((e) => e.code);
    assert.ok(codes.includes('INVALID_NAME'));
    assert.ok(codes.includes('INVALID_CADENCE'));
    assert.ok(codes.includes('INVALID_DISPUTE_WINDOW'));
    assert.ok(codes.includes('MISSING_RELEASE_TRIGGERS'));
    assert.ok(codes.includes('INVALID_SPLIT_CUSTODY'));

    const createBlocked = await admin.createAgreement(badSpec);
    assert.equal(createBlocked.status, 409);
    assert.equal(createBlocked.data.code, 'AGREEMENT_LINT_BLOCKED');
  } finally {
    await ctx.close();
  }
});

test('04. Agreement creation, single-beneficiary limit, and multi-beneficiary enrollment', async () => {
  const ctx = await bootTestServer();
  try {
    const agent = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.escrow_agent);
    const created = await agent.createAgreement({
      name: 'MedVault Clinical SaaS Single Escrow',
      depositorName: 'MedVault Health Inc.',
      applicationName: 'MedVault EHR',
      agreementType: 'three_party_single',
      depositCadenceDays: 30,
      requiredVerificationLevel: 'L1_MANIFEST',
      disputeWindowDays: 10,
      releaseTriggers: ['bankruptcy_insolvency', 'cessation_of_business'],
      requiredArtifactKinds: ['source_archive', 'build_manifest'],
      splitCustody: false,
      annualContractValueCents: 12000000,
    });
    assert.equal(created.status, 201);
    const agrId = created.data.agreement.id;

    const b1 = await agent.enrollBeneficiary(agrId, {
      organizationName: 'St. Jude Medical Network',
      contactEmail: 'legal@stjude.example',
      arrCoveredCents: 12000000,
    });
    assert.equal(b1.status, 201);

    const b2 = await agent.enrollBeneficiary(agrId, {
      organizationName: 'Second Hospital Corp',
      contactEmail: 'risk@hospital2.example',
    });
    assert.equal(b2.status, 409);
    assert.equal(b2.data.code, 'SINGLE_BENEFICIARY_LIMIT');
  } finally {
    await ctx.close();
  }
});

test('05. Release deposit seals AES-256-GCM vault + 2-of-3 Shamir shares + ESDP1 cert + manifest diff', async () => {
  const ctx = await bootTestServer();
  try {
    const depositor = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.depositor, 'eng-alice@cloudscale.example');
    const res = await depositor.submitDeposit({
      agreementId: 'agr-finledger-banking-master',
      releaseTag: 'v4.13.0-rc1',
      gitCommitSha: 'deadbeef1234567890deadbeef1234567890abcd',
      buildInstructions: 'npm ci && npm run build:repro',
      files: [
        { path: 'src/ledger/engine.js', artifactKind: 'source_archive', content: 'export function settleBatch(e){ return e.length + 1; }\n' },
        { path: 'src/ledger/settlement.js', artifactKind: 'source_archive', content: 'export const MODE = "T+0";\n' },
        { path: 'package-lock.json', artifactKind: 'build_manifest', content: '{"name":"finledger-core","lockfileVersion":3}\n' },
        { path: 'db/migrations/001_core_schema.sql', artifactKind: 'db_schema', content: 'CREATE TABLE ledger_entries (id TEXT PRIMARY KEY);\n' },
        { path: 'ops/deploy-runbook.md', artifactKind: 'deploy_runbook', content: '# FinLedger Recovery Runbook v4.13\n' },
      ],
    });
    assert.equal(res.status, 201);
    assert.equal(res.data.deposit.certificate.certType, 'ESDP1');
    assert.equal(res.data.deposit.manifestDiff.addedCount, 1);
    assert.equal(res.data.deposit.manifestDiff.modifiedCount, 3);
    assert.equal(res.data.custodianShares.length, 3);

    const jwks = (await depositor.getJwks()).data;
    const verified = verifyCertificateOffline(res.data.deposit.certificate, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.certType, 'ESDP1');
  } finally {
    await ctx.close();
  }
});

test('06. Deposit secret hygiene guard blocks raw leaked production keys and supports autoScrubSecrets', async () => {
  const ctx = await bootTestServer();
  try {
    const depositor = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.depositor, 'eng-bob@cloudscale.example');
    const leakedAwsKey = 'AKIA' + 'IOSFODNN7EXAMPLE';
    const leakedStripe = 'sk_live_' + '51AbCdEfGhIjKlMnOpQrStUvWx';

    const blocked = await depositor.submitDeposit({
      agreementId: 'agr-civicpulse-govtech',
      releaseTag: 'v2.5.0-bad',
      gitCommitSha: '1111222233334444555566667777888899990000',
      files: [
        { path: 'src/config.js', content: `const aws="${leakedAwsKey}"; const stripe="${leakedStripe}";\n` },
        { path: 'package-lock.json', content: '{}' },
        { path: 'ops/runbook.md', content: '# Runbook' },
      ],
    });
    assert.equal(blocked.status, 422);
    assert.equal(blocked.data.code, 'DEPOSIT_CONTAINS_SECRETS');
    assert.equal(blocked.data.details.secretFindings.length, 2);

    const scrubbed = await depositor.submitDeposit({
      agreementId: 'agr-civicpulse-govtech',
      releaseTag: 'v2.5.0-clean',
      gitCommitSha: '1111222233334444555566667777888899990001',
      autoScrubSecrets: true,
      files: [
        { path: 'src/config.js', content: `const aws="${leakedAwsKey}";\n` },
        { path: 'package-lock.json', content: '{}' },
        { path: 'ops/runbook.md', content: '# Runbook' },
      ],
    });
    assert.equal(scrubbed.status, 201);
    assert.equal(scrubbed.data.deposit.secretsAutoScrubbed, true);

    const admin = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.admin);
    const dec = await admin.decryptVaultArtifact(scrubbed.data.vaultArtifact.id, 'Audit scrubbed deposit bundle');
    assert.equal(dec.status, 200);
    assert.ok(!dec.data.content.includes(leakedAwsKey));
    assert.ok(dec.data.content.includes('[REDACTED_AWS_ACCESS_KEY]'));
  } finally {
    await ctx.close();
  }
});

test('07. Independent L1/L2/L3 verification enforces Strict SoD (409 SELF_VERIFICATION_FORBIDDEN) and seals ESVR1', async () => {
  const ctx = await bootTestServer();
  try {
    const depositor = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.depositor, 'shared-actor@corp.example');
    const depRes = await depositor.submitDeposit({
      agreementId: 'agr-finledger-banking-master',
      releaseTag: 'v4.14.0',
      gitCommitSha: 'aabbccddeeff00112233445566778899aabbccdd',
      buildInstructions: 'docker build --no-cache . && npm test',
      files: [
        { path: 'src/main.js', artifactKind: 'source_archive', content: 'export const v = 14;\n' },
        { path: 'package-lock.json', artifactKind: 'build_manifest', content: '{"lockfileVersion":3}\n' },
        { path: 'db/schema.sql', artifactKind: 'db_schema', content: 'CREATE TABLE t(id INT);\n' },
        { path: 'ops/runbook.md', artifactKind: 'deploy_runbook', content: '# Runbook\n' },
      ],
    });
    assert.equal(depRes.status, 201);
    const depId = depRes.data.deposit.id;

    // Same actor attempting verification via verifier key must be blocked by SoD
    const sameActorVerifier = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.verifier, 'shared-actor@corp.example');
    const sodBlocked = await sameActorVerifier.verifyDeposit(depId, { level: 'L1_MANIFEST' });
    assert.equal(sodBlocked.status, 409);
    assert.equal(sodBlocked.data.code, 'SELF_VERIFICATION_FORBIDDEN');

    // Independent verifier runs L3 full usability with RTO breach first -> FAILED
    const verifier = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.verifier, 'indep-verifier@escrow.example');
    const buildSha = sha256Hex('repro-build-v4.14.0');
    const failL3 = await verifier.verifyDeposit(depId, {
      level: 'L3_FULL_USABILITY',
      buildExitCode: 0,
      expectedBuildSha256: buildSha,
      observedBuildSha256: buildSha,
      smokeTestPassRatePct: 100,
      dbMigrationDryRunPassed: true,
      observedRtoMinutes: 999,
    });
    assert.equal(failL3.status, 201);
    assert.equal(failL3.data.verification.status, 'FAILED');
    assert.equal(failL3.data.verification.certificate, null);

    // Independent verifier passes L3 within RTO SLA -> PASSED + ESVR1 certificate
    const passL3 = await verifier.verifyDeposit(depId, {
      level: 'L3_FULL_USABILITY',
      buildExitCode: 0,
      expectedBuildSha256: buildSha,
      observedBuildSha256: buildSha,
      smokeTestPassRatePct: 100,
      dbMigrationDryRunPassed: true,
      observedRtoMinutes: 55,
    });
    assert.equal(passL3.status, 201);
    assert.equal(passL3.data.verification.status, 'PASSED');
    assert.equal(passL3.data.verification.readinessScore, 100);
    assert.equal(passL3.data.verification.certificate.certType, 'ESVR1');

    const jwks = (await verifier.getJwks()).data;
    assert.equal(verifyCertificateOffline(passL3.data.verification.certificate, jwks).valid, true);
  } finally {
    await ctx.close();
  }
});

test('08. Release Trigger rejects uncovered triggers and auto-activates Agreement Legal Hold', async () => {
  const ctx = await bootTestServer();
  try {
    const legal = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.legal, 'counsel-ben@apex.example');
    const badTrigger = await legal.requestRelease({
      agreementId: 'agr-finledger-banking-master',
      beneficiaryId: 'ben-apex-global-bank',
      triggerType: 'change_of_control_discontinuation', // not in banking agreement triggers
      evidenceSummary: 'Attempted unauthorized trigger filing.',
    });
    assert.equal(badTrigger.status, 400);
    assert.equal(badTrigger.data.code, 'TRIGGER_NOT_COVERED');

    const req = await legal.requestRelease({
      agreementId: 'agr-finledger-banking-master',
      beneficiaryId: 'ben-apex-global-bank',
      triggerType: 'bankruptcy_insolvency',
      evidenceSummary: 'Chapter 7 bankruptcy petition Case #26-11829 filed in Delaware.',
    });
    assert.equal(req.status, 201);
    assert.equal(req.data.release.status, 'PENDING_NOTICE');

    // Legal hold must now block shredding of any vaulted artifact for this agreement
    const admin = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.admin);
    const deps = (await admin.listDeposits('agr-finledger-banking-master')).data.deposits;
    const shredBlocked = await admin.shredVaultArtifact(deps[0].vaultArtifactId, 'Attempted premature erasure');
    assert.equal(shredBlocked.status, 409);
    assert.equal(shredBlocked.data.code, 'LEGAL_HOLD_ACTIVE');
  } finally {
    await ctx.close();
  }
});

test('09. Statutory dispute window blocks early release; depositor objection escalates to arbitration + ESRL1 + Shamir 2-of-3 release', async () => {
  const ctx = await bootTestServer();
  try {
    const legalRequester = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.legal, 'requester@apex.example');
    const depositor = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.depositor, 'depositor-counsel@cloudscale.example');
    const escrowAgent = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.escrow_agent, 'agent-exec@escrowforge.example');

    const rel = await legalRequester.requestRelease({
      agreementId: 'agr-finledger-banking-master',
      beneficiaryId: 'ben-apex-global-bank',
      triggerType: 'sla_material_breach',
      evidenceSummary: 'Production clearing engine outage exceeded 72 consecutive hours.',
    });
    assert.equal(rel.status, 201);
    const relId = rel.data.release.id;

    // Self-execution blocked by SoD
    const selfExec = await legalRequester.executeRelease(relId, { depositorConsented: true });
    assert.equal(selfExec.status, 409);
    assert.equal(selfExec.data.code, 'SELF_APPROVAL_FORBIDDEN');

    // Early execution during active statutory dispute window blocked
    const earlyExec = await escrowAgent.executeRelease(relId, {});
    assert.equal(earlyExec.status, 409);
    assert.equal(earlyExec.data.code, 'DISPUTE_WINDOW_ACTIVE');

    // Depositor files timely objection -> DISPUTED
    const obj = await depositor.objectToRelease(relId, {
      counterEvidence: 'Outage was caused by upstream SWIFT carrier maintenance, not depositor breach.',
    });
    assert.equal(obj.status, 200);
    assert.equal(obj.data.release.status, 'DISPUTED');

    // Executing while DISPUTED is blocked
    const disputedExec = await escrowAgent.executeRelease(relId, {});
    assert.equal(disputedExec.status, 409);
    assert.equal(disputedExec.data.code, 'RELEASE_DISPUTED');

    // Objector cannot arbitrate their own dispute (SoD)
    const adminAsObjector = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.admin, 'depositor-counsel@cloudscale.example');
    const sodArb = await adminAsObjector.arbitrateRelease(relId, { ruling: 'deny', caseReference: 'ARB-101' });
    assert.equal(sodArb.status, 409);
    assert.equal(sodArb.data.code, 'SELF_APPROVAL_FORBIDDEN');

    // Independent arbitrator grants release
    const arb = await escrowAgent.arbitrateRelease(relId, {
      ruling: 'grant',
      caseReference: 'AAA-2026-9941',
      notes: 'Independent panel confirmed material breach under Schedule C.',
    });
    assert.equal(arb.status, 200);
    assert.equal(arb.data.release.status, 'ARBITRATION_GRANTED');

    // Executing release on a split-custody deposit WITHOUT 2-of-3 Shamir shares must fail with 409 SPLIT_CUSTODY_SHARES_REQUIRED
    const noSharesExec = await escrowAgent.executeRelease(relId, {});
    assert.equal(noSharesExec.status, 409);
    assert.equal(noSharesExec.data.code, 'SPLIT_CUSTODY_SHARES_REQUIRED');

    // Providing 2-of-3 Shamir custodian shares unlocks the vault, seals ESRL1, and issues burn-after-N download link!
    const shares = ctx.seedResult.splitCustodyDemoShares;
    const executed = await escrowAgent.executeRelease(relId, {
      custodianShares: [shares[1].shareToken, shares[2].shareToken],
      maxDownloads: 1,
    });
    assert.equal(executed.status, 200);
    assert.equal(executed.data.release.status, 'RELEASED');
    assert.equal(executed.data.certificate.certType, 'ESRL1');
    assert.equal(executed.data.certificate.payload.splitCustodyQuorumVerified, true);

    const jwks = (await escrowAgent.getJwks()).data;
    assert.equal(verifyCertificateOffline(executed.data.certificate, jwks).valid, true);

    // Burn-after-1 continuity package download works once, then returns 410 RELEASE_LINK_EXHAUSTED
    const dl1 = await escrowAgent.downloadReleasePackage(executed.data.downloadLink.token);
    assert.equal(dl1.status, 200);
    assert.ok(dl1.buffer.toString('utf8').includes('finledger-core'));
    const dl2 = await escrowAgent.downloadReleasePackage(executed.data.downloadLink.token);
    assert.equal(dl2.status, 410);
  } finally {
    await ctx.close();
  }
});

test('10. Uncontested release executes cleanly after statutory dispute window elapses', async () => {
  const ctx = await bootTestServer();
  try {
    const legal = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.legal, 'gov-counsel@metro.example');
    const agent = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.escrow_agent, 'escrow-officer@escrowforge.example');

    const rel = await legal.requestRelease({
      agreementId: 'agr-civicpulse-govtech',
      beneficiaryId: 'ben-metro-civic-cloud',
      triggerType: 'cessation_of_business',
      evidenceSummary: 'Depositor formally dissolved operations effective today.',
      requestedAt: '2026-01-01T00:00:00.000Z',
    });
    assert.equal(rel.status, 201);

    const exec = await agent.executeRelease(rel.data.release.id, {
      nowIso: '2026-02-01T00:00:00.000Z',
    });
    assert.equal(exec.status, 200);
    assert.equal(exec.data.release.status, 'RELEASED');
    assert.equal(exec.data.certificate.payload.basis, 'statutory_notice_window_elapsed');
  } finally {
    await ctx.close();
  }
});

test('11. Dual-Control SoD Waivers (ESWA1) unblock overdue cadence in Continuity Gate', async () => {
  const ctx = await bootTestServer();
  try {
    const depositor = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.depositor, 'ops-dev@cloudscale.example');
    const legal = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.legal, 'legal-approver@escrowforge.example');

    // Simulate 45 days in the future (exceeds 30-day cadence SLA)
    const futureIso = new Date(Date.now() + 45 * 86400000).toISOString();
    const blockedGate = await depositor.evaluateGate({ agreementId: 'agr-finledger-banking-master', nowIso: futureIso }, { strict: true });
    assert.equal(blockedGate.status, 409);
    assert.equal(blockedGate.data.code, 'ESCROW_GATE_BLOCKED');
    assert.ok(blockedGate.data.reasons.some((r) => r.code === 'DEPOSIT_CADENCE_OVERDUE'));

    // Request cadence extension waiver
    const wav = await depositor.requestWaiver({
      agreementId: 'agr-finledger-banking-master',
      waiverType: 'cadence_extension',
      durationDays: 60,
      justification: 'Scheduled quarterly banking core freeze during year-end ledger close.',
    });
    assert.equal(wav.status, 201);

    // Self-approval blocked
    const selfDecide = await makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.admin, 'ops-dev@cloudscale.example')
      .decideWaiver(wav.data.waiver.id, 'approve', 'self');
    assert.equal(selfDecide.status, 409);
    assert.equal(selfDecide.data.code, 'SELF_APPROVAL_FORBIDDEN');

    // Independent legal approves -> ESWA1 cert
    const approved = await legal.decideWaiver(wav.data.waiver.id, 'approve', 'Approved for Q4 freeze');
    assert.equal(approved.status, 200);
    assert.equal(approved.data.waiver.status, 'APPROVED');
    assert.equal(approved.data.waiver.certificate.certType, 'ESWA1');

    // Gate now allows (WARN) with waiver active
    const gateAfter = await depositor.evaluateGate({ agreementId: 'agr-finledger-banking-master', nowIso: futureIso });
    assert.equal(gateAfter.status, 200);
    assert.equal(gateAfter.data.allowed, true);
    assert.equal(gateAfter.data.verdict, 'WARN');
  } finally {
    await ctx.close();
  }
});

test('12. Workspace & agreement freeze controls block deposits (423) and gate (409)', async () => {
  const ctx = await bootTestServer();
  try {
    const admin = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.admin);
    const dep = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.depositor);

    await admin.setWorkspaceFreeze(true, 'Emergency audit lock');
    const blocked = await dep.submitDeposit({
      agreementId: 'agr-civicpulse-govtech',
      releaseTag: 'v9.9.9',
      gitCommitSha: 'abcdef1234567',
      files: [{ path: 'a.js', content: 'x' }],
    });
    assert.equal(blocked.status, 423);
    assert.equal(blocked.data.code, 'WORKSPACE_FROZEN');

    await admin.setWorkspaceFreeze(false, 'Cleared');
    await admin.setAgreementFreeze('agr-civicpulse-govtech', true, 'Dispute hold');
    const agrBlocked = await dep.submitDeposit({
      agreementId: 'agr-civicpulse-govtech',
      releaseTag: 'v9.9.9',
      gitCommitSha: 'abcdef1234567',
      files: [{ path: 'a.js', content: 'x' }],
    });
    assert.equal(agrBlocked.status, 423);
    assert.equal(agrBlocked.data.code, 'AGREEMENT_FROZEN');
  } finally {
    await ctx.close();
  }
});

test('13. Continuity Radar Sweep deduplicates alerts within 24h cooldown and seals ESPS1 posture certificate', async () => {
  const ctx = await bootTestServer();
  try {
    const admin = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.admin);
    const futureIso = new Date(Date.now() + 75 * 86400000).toISOString();
    const s1 = await admin.runRadarSweep(futureIso);
    assert.equal(s1.status, 200);
    assert.ok(s1.data.newAlertsCount >= 2);
    assert.equal(s1.data.postureCertificate.certType, 'ESPS1');

    // Second sweep 1 hour later must produce 0 duplicate alerts
    const futurePlus1h = new Date(new Date(futureIso).getTime() + 3600000).toISOString();
    const s2 = await admin.runRadarSweep(futurePlus1h);
    assert.equal(s2.status, 200);
    assert.equal(s2.data.newAlertsCount, 0);

    const jwks = (await admin.getJwks()).data;
    assert.equal(verifyCertificateOffline(s1.data.postureCertificate, jwks).valid, true);
  } finally {
    await ctx.close();
  }
});

test('14. Dual-key zero-downtime Ed25519 JWKS rotation preserves offline verification of prior certificates', async () => {
  const ctx = await bootTestServer();
  try {
    const admin = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.admin);
    const oldDeposits = (await admin.listDeposits()).data.deposits;
    const oldCert = oldDeposits[0].certificate;

    const rot = await admin.rotateSigningKey();
    assert.equal(rot.status, 200);
    assert.equal(rot.data.jwks.keys.length, 2);
    assert.notEqual(rot.data.activeKid, rot.data.previousKid);

    // Old cert verifies against rotated dual-key JWKS
    const vOld = verifyCertificateOffline(oldCert, rot.data.jwks);
    assert.equal(vOld.valid, true);

    // Tampered payload fails verification
    const tampered = JSON.parse(JSON.stringify(oldCert));
    tampered.payload.releaseTag = 'v999.tampered';
    assert.equal(verifyCertificateOffline(tampered, rot.data.jwks).valid, false);
  } finally {
    await ctx.close();
  }
});

test('15. AES-256-GCM AAD Vault enforces mandatory reason, detects ciphertext tamper (422), rotates KEK, and shreds cleanly', async () => {
  const ctx = await bootTestServer();
  try {
    const admin = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.admin);
    const stored = await admin.storeVaultArtifact({
      title: 'Schedule B — Cloud AWS Root Account Recovery Procedures',
      kind: 'legal_schedule',
      agreementId: 'agr-civicpulse-govtech',
      content: 'CONFIDENTIAL_RECOVERY_STEP_1: Transfer Route53 hosted zone.',
      splitCustody: false,
    });
    assert.equal(stored.status, 201);
    const artId = stored.data.artifact.id;

    // Short decrypt reason rejected
    const noReason = await admin.decryptVaultArtifact(artId, 'abc');
    assert.equal(noReason.status, 400);
    assert.equal(noReason.data.code, 'DECRYPT_REASON_REQUIRED');

    // Rotate KEK from kek-v1 -> kek-v2 and verify seamless decrypt
    const rot = await admin.rotateVaultKey();
    assert.equal(rot.status, 200);
    assert.equal(rot.data.activeVersion, 'kek-v2');
    assert.ok(rot.data.rewrappedCount >= 1);

    const dec = await admin.decryptVaultArtifact(artId, 'Quarterly auditor verification');
    assert.equal(dec.status, 200);
    assert.ok(dec.data.content.includes('CONFIDENTIAL_RECOVERY_STEP_1'));

    // Tamper raw ciphertext in store -> 422 VAULT_TAMPER_DETECTED
    const rawRec = ctx.store.state.vaultArtifacts.find((a) => a.id === artId);
    const origCt = rawRec.ciphertext;
    rawRec.ciphertext = Buffer.from('tampered-bytes-1234567890').toString('base64');
    const tamperedRes = await admin.decryptVaultArtifact(artId, 'Tamper verification check');
    assert.equal(tamperedRes.status, 422);
    assert.equal(tamperedRes.data.code, 'VAULT_TAMPER_DETECTED');
    rawRec.ciphertext = origCt;

    // Shred when no legal hold -> 410 ARTIFACT_SHREDDED on subsequent decrypt
    const shred = await admin.shredVaultArtifact(artId, 'Agreement superseded');
    assert.equal(shred.status, 200);
    assert.equal(shred.data.artifact.shredded, true);
    const afterShred = await admin.decryptVaultArtifact(artId, 'Post-shred attempt');
    assert.equal(afterShred.status, 410);
    assert.equal(afterShred.data.code, 'ARTIFACT_SHREDDED');
  } finally {
    await ctx.close();
  }
});

test('16. Zero-Leakage Salted-Scrypt PIN-Gated Beneficiary Continuity Portal (ESBP1) + JTI revocation + zero internal leakage', async () => {
  const ctx = await bootTestServer();
  try {
    const anon = makeClient(ctx.baseUrl, '');
    const admin = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.admin);

    // Wrong PIN -> 401
    const badPin = await anon.unlockPortal('apex-bank-continuity', '000000');
    assert.equal(badPin.status, 401);
    assert.equal(badPin.data.code, 'INVALID_PIN');

    // Correct PIN -> ESBP1 token
    const ok = await anon.unlockPortal('apex-bank-continuity', ctx.seedResult.demoPortal.pin);
    assert.equal(ok.status, 200);
    assert.ok(ok.data.token.startsWith('ESBP1.'));

    // Fetch bundle and assert ZERO internal notes, ACV, billing codes, or sibling beneficiaries leaked
    const bundle = await anon.getPortalBundle('apex-bank-continuity', ok.data.token);
    assert.equal(bundle.status, 200);
    const bundleStr = JSON.stringify(bundle.data);
    assert.ok(!bundleStr.includes('CONFIDENTIAL_INTERNAL'));
    assert.ok(!bundleStr.includes('INT-COST-APEX'));
    assert.ok(!bundleStr.includes('Meridian Clearing'));
    assert.equal(bundle.data.agreement.annualContractValueCents, undefined);
    assert.ok(bundle.data.deposits.length >= 1);

    // Cross-portal slug reuse blocked (403)
    const crossSlug = await anon.getPortalBundle('other-slug', ok.data.token);
    assert.equal(crossSlug.status, 403);

    // Instant JTI revocation -> 401 TOKEN_REVOKED
    const rev = await admin.revokePortalToken(ok.data.jti);
    assert.equal(rev.status, 200);
    const afterRev = await anon.getPortalBundle('apex-bank-continuity', ok.data.token);
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.data.code, 'TOKEN_REVOKED');
  } finally {
    await ctx.close();
  }
});

test('17. Hardened SSRF Guard blocks cloud metadata, private IPs, IPv4-mapped IPv6 hex, credentials, and decimal/octal/hex IPs', () => {
  const cases = [
    ['http://169.254.169.254/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
    ['http://metadata.google.internal/computeMetadata/v1/', 'SSRF_METADATA_BLOCKED'],
    ['http://[::ffff:169.254.169.254]/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
    ['http://[::ffff:127.0.0.1]/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
    ['http://127.0.0.1:4060/hook', 'SSRF_LOOPBACK_BLOCKED'],
    ['http://10.0.0.5/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
    ['http://192.168.1.20/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
    ['http://2130706433/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
    ['http://0x7f000001/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
    ['http://0177.0.0.1/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
    ['https://user:pass@hooks.example.com/wh', 'SSRF_CREDENTIALS_BLOCKED'],
    ['file:///etc/passwd', 'SSRF_SCHEME_BLOCKED'],
    ['https://svc.cluster.local/hook', 'SSRF_INTERNAL_HOST_BLOCKED'],
  ];
  for (const [url, expectedCode] of cases) {
    const res = validateOutboundUrl(url, { allowLocalhost: false });
    assert.equal(res.valid, false, `Expected SSRF block for ${url}`);
    assert.equal(res.code, expectedCode, `Unexpected SSRF code for ${url}`);
  }
  assert.equal(validateOutboundUrl('https://hooks.enterprise.example/escrow').valid, true);
});

test('18. Live local HMAC-SHA256 webhook delivery, dual-secret rotation (v1 + v1_prev), 1-click replay & Express middleware', async () => {
  const received = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({ headers: req.headers, rawBody: Buffer.concat(chunks).toString('utf8') });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"received":true}');
    });
  });
  await new Promise((resolve) => sink.listen(0, '127.0.0.1', resolve));
  const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

  const ctx = await bootTestServer({ allowLocalhostWebhooks: true });
  try {
    const admin = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.admin);
    const reg = await admin.registerWebhook({
      name: 'Local Sink',
      url: sinkUrl,
      events: ['*'],
      allowLocalhost: true,
    });
    assert.equal(reg.status, 201);
    const hookId = reg.data.webhook.id;
    const oldSecret = reg.data.webhook.secret;

    const t1 = await admin.testWebhook(hookId);
    assert.equal(t1.status, 200);
    assert.equal(t1.data.delivery.status, 'delivered');
    assert.equal(received.length, 1);

    const v1 = verifyWebhookSignature(received[0].rawBody, received[0].headers['x-escrowforge-signature'], oldSecret);
    assert.equal(v1.valid, true);

    // Rotate secret -> deliveries include both v1 and v1_prev so old subscribers don't break
    const rot = await admin.rotateWebhookSecret(hookId);
    assert.equal(rot.status, 200);
    const rep = await admin.replayDelivery(t1.data.delivery.id);
    assert.equal(rep.status, 200);
    assert.equal(rep.data.delivery.status, 'delivered');
    assert.equal(received.length, 2);

    assert.equal(
      verifyWebhookSignature(received[1].rawBody, received[1].headers['x-escrowforge-signature'], oldSecret).valid,
      true
    );
    assert.equal(
      verifyWebhookSignature(received[1].rawBody, received[1].headers['x-escrowforge-signature'], rot.data.secret).valid,
      true
    );

    // Express webhook middleware verification
    const mw = escrowForgeWebhookMiddleware({ secret: rot.data.secret });
    let mwPassed = false;
    mw({ headers: received[1].headers, rawBody: received[1].rawBody }, {}, () => { mwPassed = true; });
    assert.equal(mwPassed, true);

    let mwRejectedCode = 0;
    mw(
      { headers: { 'x-escrowforge-signature': 't=1,v1=deadbeef' }, rawBody: '{}' },
      { status(code) { mwRejectedCode = code; return { json() {} }; } },
      () => {}
    );
    assert.equal(mwRejectedCode, 401);
  } finally {
    await ctx.close();
    await new Promise((resolve) => sink.close(resolve));
  }
});

test('19. Scoped 6-role RBAC enforcement, agreement-scope isolation, observer redaction, and API key revocation', async () => {
  const ctx = await bootTestServer();
  try {
    const admin = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.admin);
    const observer = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.observer);

    // Observer cannot mutate agreements or decrypt vault
    const obsMut = await observer.createAgreement({ name: 'Nope' });
    assert.equal(obsMut.status, 403);
    const obsVault = await observer._request('GET', '/api/vault');
    assert.equal(obsVault.status, 403);

    // Observer receives redacted internalNotes, billing codes & ACV
    const obsAgrs = await observer.listAgreements();
    assert.equal(obsAgrs.status, 200);
    assert.equal(obsAgrs.data.agreements[0].internalNotes, '[REDACTED]');
    assert.equal(obsAgrs.data.agreements[0].annualContractValueCents, null);

    // Issue agreement-scoped depositor key for govtech only
    const scoped = await admin.createApiKey({
      name: 'CivicPulse CI Depositor',
      role: 'depositor',
      agreementScope: 'agr-civicpulse-govtech',
    });
    assert.equal(scoped.status, 201);
    const scopedClient = makeClient(ctx.baseUrl, scoped.data.rawKey);

    // Scoped client sees only its agreement and is blocked (403) from submitting to banking agreement
    const visibleAgrs = await scopedClient.listAgreements();
    assert.equal(visibleAgrs.data.agreements.length, 1);
    assert.equal(visibleAgrs.data.agreements[0].id, 'agr-civicpulse-govtech');

    const crossDeposit = await scopedClient.submitDeposit({
      agreementId: 'agr-finledger-banking-master',
      releaseTag: 'v9.0.0',
      gitCommitSha: 'abcdef1234567',
      files: [{ path: 'a.js', content: 'x' }],
    });
    assert.equal(crossDeposit.status, 403);
    assert.equal(crossDeposit.data.code, 'AGREEMENT_SCOPE_DENIED');

    // Revoke key -> 401 UNAUTHORIZED
    await admin.revokeApiKey(scoped.data.key.id);
    const afterRevoke = await scopedClient.listAgreements();
    assert.equal(afterRevoke.status, 401);
  } finally {
    await ctx.close();
  }
});

test('20. Live SSE stream (/api/events) delivers real-time escrow deposit events', async () => {
  const ctx = await bootTestServer();
  try {
    const receivedChunks = [];
    const sseReq = await new Promise((resolve, reject) => {
      const target = new URL(`${ctx.baseUrl}/api/events`);
      const req = http.request(
        {
          hostname: target.hostname,
          port: target.port,
          path: target.pathname,
          method: 'GET',
          headers: { Authorization: `Bearer ${ctx.seedResult.apiKeys.admin}` },
        },
        (res) => {
          res.on('data', (chunk) => receivedChunks.push(chunk.toString('utf8')));
          resolve({ req, res });
        }
      );
      req.on('error', reject);
      req.end();
    });

    const depositor = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.depositor, 'sse-test@cloudscale.example');
    await depositor.submitDeposit({
      agreementId: 'agr-civicpulse-govtech',
      releaseTag: 'v2.6.0-sse',
      gitCommitSha: '9988776655443322110099887766554433221100',
      files: [
        { path: 'src/index.js', content: 'export const sse = true;\n' },
        { path: 'package-lock.json', content: '{}' },
        { path: 'ops/runbook.md', content: '# Runbook' },
      ],
    });

    await new Promise((r) => setTimeout(r, 120));
    sseReq.req.destroy();

    const joined = receivedChunks.join('');
    assert.ok(joined.includes('event: connected'));
    assert.ok(joined.includes('event: deposit.submitted'));
    assert.ok(joined.includes('v2.6.0-sse'));
  } finally {
    await ctx.close();
  }
});

test('21. Raw UTF-8 BOM (0xEF 0xBB 0xBF) formula-safe CSV exports neutralize spreadsheet injection', async () => {
  const ctx = await bootTestServer();
  try {
    const admin = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.admin);
    const dep = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.depositor);
    await dep.submitDeposit({
      agreementId: 'agr-civicpulse-govtech',
      releaseTag: '=CMD("calc")',
      gitCommitSha: '1234567890abcdef',
      files: [
        { path: 'src/a.js', content: 'x' },
        { path: 'package-lock.json', content: '{}' },
        { path: 'ops/runbook.md', content: '# r' },
      ],
    });

    const raw = await admin.exportDepositsCsvRaw();
    assert.equal(raw.status, 200);
    assert.equal(raw.buffer[0], 0xef);
    assert.equal(raw.buffer[1], 0xbb);
    assert.equal(raw.buffer[2], 0xbf);
    const csvText = raw.buffer.slice(3).toString('utf8');
    assert.ok(csvText.includes("'=CMD(\"\"calc\"\")"));
  } finally {
    await ctx.close();
  }
});

test('22. XSS-safe printable A4 Continuity Compliance Pack HTML, Forensic JSON Bundle & Prometheus /metrics', async () => {
  const ctx = await bootTestServer();
  try {
    const admin = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.admin);
    await admin.createAgreement({
      name: '<script>alert("xss")</script> Safe Escrow',
      depositorName: 'XSS Test Corp',
      applicationName: 'SafeApp',
      depositCadenceDays: 30,
      requiredVerificationLevel: 'L1_MANIFEST',
      disputeWindowDays: 10,
      releaseTriggers: ['bankruptcy_insolvency'],
      requiredArtifactKinds: ['source_archive'],
    });

    const htmlRes = await admin.exportContinuityPackHtml();
    assert.equal(htmlRes.status, 200);
    assert.equal(htmlRes.headers['content-security-policy'], STRICT_CSP);
    assert.ok(!htmlRes.raw.includes('<script>alert("xss")</script>'));
    assert.ok(htmlRes.raw.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));

    const forensic = await admin.exportForensicBundle();
    assert.equal(forensic.status, 200);
    assert.equal(forensic.data.auditVerification.valid, true);
    assert.ok(Array.isArray(forensic.data.jwks.keys));

    const metrics = await admin._request('GET', '/metrics');
    assert.equal(metrics.status, 200);
    assert.ok(metrics.raw.includes('escrowforge_readiness_score'));
    assert.ok(metrics.raw.includes('escrowforge_deposits_verified_total'));
  } finally {
    await ctx.close();
  }
});

test('23. Tamper-evident SHA-256 audit chain detects mutation and prototype-pollution payloads are stripped', async () => {
  const ctx = await bootTestServer();
  try {
    const admin = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.admin);
    // Attempt prototype pollution in POST body
    await admin._request('POST', '/api/agreements/lint', {
      body: JSON.parse('{"name":"Test","__proto__":{"polluted":true}}'),
    });
    assert.equal(({}).polluted, undefined);

    const okAudit = await admin.verifyAuditChain();
    assert.equal(okAudit.status, 200);
    assert.equal(okAudit.data.valid, true);

    // Mutate audit entry in-place and confirm tamper detection
    ctx.store.state.auditLog[0].action = 'tampered.action';
    const broken = await admin.verifyAuditChain();
    assert.equal(broken.status, 200);
    assert.equal(broken.data.valid, false);
    assert.equal(broken.data.reason, 'ENTRY_HASH_TAMPERED');
  } finally {
    await ctx.close();
  }
});

test('24. Atomic disk persistence survives full server restart with intact audit chain & certificates', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'escrowforge-persist-'));
  const dataFile = path.join(tmpDir, 'state.json');
  try {
    const ctx1 = await bootTestServer({ dataFile, seedDemo: true });
    const adminKey = ctx1.seedResult.apiKeys.admin;
    const depCount1 = ctx1.store.state.deposits.length;
    await ctx1.close();

    const ctx2 = await bootTestServer({ dataFile, seedDemo: true });
    assert.equal(ctx2.seedResult.seeded, false);
    const admin = makeClient(ctx2.baseUrl, adminKey);
    const deps = await admin.listDeposits();
    assert.equal(deps.status, 200);
    assert.equal(deps.data.deposits.length, depCount1);
    const audit = await admin.verifyAuditChain();
    assert.equal(audit.data.valid, true);
    await ctx2.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('25. Express middleware requireEscrowReadiness enforces HTTP 451 when blocked and passes when compliant', async () => {
  const ctx = await bootTestServer();
  try {
    const admin = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.admin);
    const mw = requireEscrowReadiness({ client: admin, agreementId: 'agr-finledger-banking-master' });

    let allowedCalled = false;
    await mw({}, {}, () => { allowedCalled = true; });
    assert.equal(allowedCalled, true);

    await admin.setAgreementFreeze('agr-finledger-banking-master', true, 'Hold');
    let blockedStatus = 0;
    let blockedBody = null;
    await mw(
      {},
      { status(code) { blockedStatus = code; return { json(b) { blockedBody = b; } }; } },
      () => {}
    );
    assert.equal(blockedStatus, 451);
    assert.equal(blockedBody.code, 'ESCROW_READINESS_BLOCKED');
  } finally {
    await ctx.close();
  }
});

test('26. Official Async CLI (lint-agreement, escrow-gate exit 0/2, verify-cert, status)', async () => {
  const ctx = await bootTestServer();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'escrowforge-cli-'));
  const cliPath = path.join(__dirname, '..', 'bin', 'escrowforge.js');
  try {
    // 1) lint-agreement exit 0 on valid spec, exit 2 on invalid spec
    const validFile = path.join(tmpDir, 'valid.json');
    fs.writeFileSync(validFile, JSON.stringify({
      name: 'CLI Valid Agreement',
      depositorName: 'Acme Corp',
      applicationName: 'Acme Core',
      releaseTriggers: ['bankruptcy_insolvency'],
      requiredArtifactKinds: ['source_archive'],
    }));
    const lintOk = await runCliAsync([cliPath, 'lint-agreement', validFile]);
    assert.equal(lintOk.code, 0);
    assert.equal(JSON.parse(lintOk.stdout).valid, true);

    const invalidFile = path.join(tmpDir, 'invalid.json');
    fs.writeFileSync(invalidFile, JSON.stringify({ name: 'X', releaseTriggers: [] }));
    const lintFail = await runCliAsync([cliPath, 'lint-agreement', invalidFile]);
    assert.equal(lintFail.code, 2);

    // 2) escrow-gate exit 0 when compliant, exit 2 when overdue
    const gatePass = await runCliAsync([
      cliPath, 'escrow-gate', '--server', ctx.baseUrl, '--api-key', ctx.seedResult.apiKeys.admin, '--agreement', 'agr-finledger-banking-master',
    ]);
    assert.equal(gatePass.code, 0);
    assert.equal(JSON.parse(gatePass.stdout).allowed, true);

    const overdueIso = new Date(Date.now() + 90 * 86400000).toISOString();
    const gateFail = await runCliAsync([
      cliPath, 'escrow-gate', '--server', ctx.baseUrl, '--api-key', ctx.seedResult.apiKeys.admin, '--agreement', 'agr-finledger-banking-master', '--now', overdueIso,
    ]);
    assert.equal(gateFail.code, 2);

    // 3) verify-cert offline against live JWKS URL
    const certFile = path.join(tmpDir, 'cert.json');
    fs.writeFileSync(certFile, JSON.stringify(ctx.store.state.deposits[0].certificate));
    const certOut = await runCliAsync([
      cliPath, 'verify-cert', certFile, '--jwks', `${ctx.baseUrl}/.well-known/jwks.json`,
    ]);
    assert.equal(certOut.code, 0);
    assert.equal(JSON.parse(certOut.stdout).valid, true);

    // 4) status command
    const statusOut = await runCliAsync([cliPath, 'status', '--server', ctx.baseUrl]);
    assert.equal(statusOut.code, 0);
    assert.equal(JSON.parse(statusOut.stdout).product, 'EscrowForge');
  } finally {
    await ctx.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('27. Strict CSP Hygiene (zero inline scripts, event handlers, styles, or innerHTML) and 100% UI-to-API route parity', async () => {
  const ctx = await bootTestServer();
  try {
    const publicDir = path.join(__dirname, '..', 'public');
    for (const htmlFile of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(publicDir, htmlFile), 'utf8');
      assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(content), `Inline <script> found in ${htmlFile}`);
      assert.ok(!/\son[a-z]+\s*=/i.test(content), `Inline event handler found in ${htmlFile}`);
      assert.ok(!/\sstyle\s*=/i.test(content), `Inline style attribute found in ${htmlFile}`);
    }
    for (const jsFile of ['app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(publicDir, jsFile), 'utf8');
      assert.ok(!/\.innerHTML\s*=/.test(content), `innerHTML assignment found in ${jsFile}`);
    }

    // Verify served HTML carries strict CSP header and static assets serve 200
    const anon = makeClient(ctx.baseUrl, '');
    for (const p of ['/', '/portal/apex-bank-continuity']) {
      const res = await anon._request('GET', p);
      assert.equal(res.status, 200);
      assert.equal(res.headers['content-security-policy'], STRICT_CSP);
    }
    for (const asset of ['/styles.css', '/app.js', '/portal.js', '/widget.js', '/widget/finledger-banking-master.js']) {
      const res = await anon._request('GET', asset);
      assert.equal(res.status, 200);
    }

    // Verify every static /api/... route called in public/app.js exists in src/server.js
    const appJs = fs.readFileSync(path.join(publicDir, 'app.js'), 'utf8');
    const serverJs = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const staticApiPaths = Array.from(appJs.matchAll(/api\('[A-Z]+',\s*'(\/api\/[^']+)'/g)).map((m) => m[1]);
    assert.ok(staticApiPaths.length >= 15);
    for (const route of staticApiPaths) {
      assert.ok(serverJs.includes(`'${route}'`), `UI route ${route} missing in src/server.js`);
    }
  } finally {
    await ctx.close();
  }
});

test('28. Portal beneficiary can file a formal release trigger directly via authenticated portal session', async () => {
  const ctx = await bootTestServer();
  try {
    const anon = makeClient(ctx.baseUrl, '');
    const unlock = await anon.unlockPortal('apex-bank-continuity', ctx.seedResult.demoPortal.pin);
    assert.equal(unlock.status, 200);

    const filed = await anon._request('POST', '/api/portals/apex-bank-continuity/release-requests', {
      headers: { Authorization: `Bearer ${unlock.data.token}` },
      body: {
        triggerType: 'failure_to_support',
        evidenceSummary: 'Depositor ceased Severity-1 support responses for 14 consecutive days.',
      },
    });
    assert.equal(filed.status, 201);
    assert.equal(filed.data.release.beneficiaryId, 'ben-apex-global-bank');
    assert.equal(filed.data.release.status, 'PENDING_NOTICE');

    // Bundle now reflects the newly filed release request
    const bundle = await anon.getPortalBundle('apex-bank-continuity', unlock.data.token);
    assert.equal(bundle.data.releaseRequests.length, 1);
  } finally {
    await ctx.close();
  }
});

test('29. Split-custody vault rejects wrong/forged Shamir shares (403 INVALID_CUSTODIAN_SHARES) and duplicate share indices (400)', async () => {
  const ctx = await bootTestServer();
  try {
    const admin = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.admin);
    const stored = await admin.storeVaultArtifact({
      title: 'Split-Custody Master Signing Seed',
      kind: 'deposit_bundle',
      agreementId: 'agr-finledger-banking-master',
      content: 'TOP_SECRET_ESCROW_BUILD_BUNDLE',
      splitCustody: true,
      threshold: 2,
      totalShares: 3,
    });
    assert.equal(stored.status, 201);
    const artId = stored.data.artifact.id;
    const shares = stored.data.custodianShares;

    // Duplicate share index rejected
    const dup = await admin.decryptVaultArtifact(artId, 'Test duplicate share', [shares[0].shareToken, shares[0].shareToken]);
    assert.equal(dup.status, 400);
    assert.equal(dup.data.code, 'DUPLICATE_CUSTODIAN_SHARE');

    // Forged share rejected with 403 INVALID_CUSTODIAN_SHARES
    const forgedShare = `ESSH1.2.${'ff'.repeat(32)}`;
    const bad = await admin.decryptVaultArtifact(artId, 'Test forged share', [shares[0].shareToken, forgedShare]);
    assert.equal(bad.status, 403);
    assert.equal(bad.data.code, 'INVALID_CUSTODIAN_SHARES');

    // Genuine 2-of-3 quorum succeeds
    const good = await admin.decryptVaultArtifact(artId, 'Authorized quorum recovery', [shares[0].shareToken, shares[2].shareToken]);
    assert.equal(good.status, 200);
    assert.equal(good.data.content, 'TOP_SECRET_ESCROW_BUILD_BUNDLE');
  } finally {
    await ctx.close();
  }
});

test('30. Deposit manifest rejects path traversal (..) and duplicate paths', async () => {
  const ctx = await bootTestServer();
  try {
    const dep = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.depositor);
    const trav = await dep.submitDeposit({
      agreementId: 'agr-civicpulse-govtech',
      releaseTag: 'v2.9.0',
      gitCommitSha: 'abcdef1234567',
      files: [{ path: '../etc/passwd', content: 'root:x' }],
    });
    assert.equal(trav.status, 400);
    assert.equal(trav.data.code, 'UNSAFE_FILE_PATH');

    const dup = await dep.submitDeposit({
      agreementId: 'agr-civicpulse-govtech',
      releaseTag: 'v2.9.0',
      gitCommitSha: 'abcdef1234567',
      files: [
        { path: 'src/a.js', content: '1' },
        { path: 'src/a.js', content: '2' },
      ],
    });
    assert.equal(dup.status, 400);
    assert.equal(dup.data.code, 'DUPLICATE_MANIFEST_PATH');
  } finally {
    await ctx.close();
  }
});

test('31. Agreements CSV & Releases CSV exports carry raw UTF-8 BOM and valid rows', async () => {
  const ctx = await bootTestServer();
  try {
    const admin = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.admin);
    const agrCsv = await admin._request('GET', '/api/exports/agreements.csv', { rawBuffer: true });
    assert.equal(agrCsv.status, 200);
    assert.equal(agrCsv.buffer[0], 0xef);
    assert.equal(agrCsv.buffer[1], 0xbb);
    assert.equal(agrCsv.buffer[2], 0xbf);
    assert.ok(agrCsv.buffer.toString('utf8').includes('agr-finledger-banking-master'));

    const relCsv = await admin._request('GET', '/api/exports/releases.csv', { rawBuffer: true });
    assert.equal(relCsv.status, 200);
    assert.equal(relCsv.buffer[0], 0xef);
  } finally {
    await ctx.close();
  }
});

test('32. Public summary slug filtering and server-side /api/certs/verify endpoint', async () => {
  const ctx = await bootTestServer();
  try {
    const admin = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.admin);
    const pub = await admin.publicSummary('finledger-banking-master');
    assert.equal(pub.status, 200);
    assert.equal(pub.data.activeAgreements, 1);
    assert.equal(pub.data.splitCustodyProtected, true);

    const cert = ctx.store.state.deposits[0].certificate;
    const v = await admin.verifyCertificate(cert);
    assert.equal(v.status, 200);
    assert.equal(v.data.valid, true);
    assert.equal(v.data.certType, 'ESDP1');
  } finally {
    await ctx.close();
  }
});

test('33. Agreement legal-hold toggle API blocks and unblocks vault shredding cleanly', async () => {
  const ctx = await bootTestServer();
  try {
    const admin = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.admin);
    const stored = await admin.storeVaultArtifact({
      title: 'Temporary Escrow Runbook Draft',
      kind: 'deploy_runbook',
      agreementId: 'agr-civicpulse-govtech',
      content: 'Draft recovery steps',
      splitCustody: false,
    });
    const artId = stored.data.artifact.id;

    await admin.setLegalHold('agr-civicpulse-govtech', true, 'Pending compliance review');
    const blocked = await admin.shredVaultArtifact(artId, 'Attempt during hold');
    assert.equal(blocked.status, 409);
    assert.equal(blocked.data.code, 'LEGAL_HOLD_ACTIVE');

    await admin.setLegalHold('agr-civicpulse-govtech', false, 'Review cleared');
    const cleared = await admin.shredVaultArtifact(artId, 'Superseded draft');
    assert.equal(cleared.status, 200);
    assert.equal(cleared.data.artifact.shredded, true);
  } finally {
    await ctx.close();
  }
});

test('34. Portal creation API provisions new PIN-gated beneficiary portal and rejects duplicate slugs', async () => {
  const ctx = await bootTestServer();
  try {
    const legal = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.legal);
    const created = await legal.createPortal({
      slug: 'meridian-continuity',
      title: 'Meridian Clearing Continuity Vault',
      agreementId: 'agr-finledger-banking-master',
      beneficiaryId: 'ben-meridian-clearing',
      pin: '775533',
    });
    assert.equal(created.status, 201);
    assert.equal(created.data.portal.portalUrl, '/portal/meridian-continuity');

    const dup = await legal.createPortal({
      slug: 'meridian-continuity',
      agreementId: 'agr-finledger-banking-master',
      beneficiaryId: 'ben-meridian-clearing',
      pin: '775533',
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.data.code, 'PORTAL_SLUG_EXISTS');

    const anon = makeClient(ctx.baseUrl, '');
    const unlock = await anon.unlockPortal('meridian-continuity', '775533');
    assert.equal(unlock.status, 200);
    const bundle = await anon.getPortalBundle('meridian-continuity', unlock.data.token);
    assert.equal(bundle.data.beneficiary.organizationName, 'Meridian Clearing Corp.');
  } finally {
    await ctx.close();
  }
});

test('35. Verification fails cleanly when observed manifest SHA-256 mismatches deposited seal', async () => {
  const ctx = await bootTestServer();
  try {
    const verifier = makeClient(ctx.baseUrl, ctx.seedResult.apiKeys.verifier, 'auditor-hash@escrow.example');
    const depId = ctx.store.state.deposits[0].id;
    const res = await verifier.verifyDeposit(depId, {
      level: 'L1_MANIFEST',
      observedManifestSha256: '0'.repeat(64),
    });
    assert.equal(res.status, 201);
    assert.equal(res.data.verification.status, 'FAILED');
    assert.ok(res.data.verification.findings.some((f) => f.code === 'MANIFEST_DIGEST_MISMATCH'));
  } finally {
    await ctx.close();
  }
});

test('36. Unauthenticated requests to protected endpoints return 401 UNAUTHORIZED', async () => {
  const ctx = await bootTestServer();
  try {
    const anon = makeClient(ctx.baseUrl, '');
    for (const [m, p] of [
      ['GET', '/api/summary'],
      ['GET', '/api/agreements'],
      ['GET', '/api/deposits'],
      ['GET', '/api/vault'],
      ['GET', '/api/keys'],
      ['GET', '/metrics'],
    ]) {
      const r = await anon._request(m, p);
      assert.equal(r.status, 401, `Expected 401 for ${m} ${p}`);
    }
  } finally {
    await ctx.close();
  }
});
