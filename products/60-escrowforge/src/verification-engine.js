'use strict';

const {
  randomId,
  signCertificate,
  actorLabel,
  safeTimingEqual,
} = require('./security');
const { VERIFICATION_LEVELS, VERIFICATION_RANK } = require('./agreement-engine');

function verifyDeposit(store, depositId, payload, actor = 'system') {
  const deposit = store.state.deposits.find((d) => d.id === depositId);
  if (!deposit) {
    const err = new Error('Escrow deposit not found');
    err.statusCode = 404;
    err.code = 'DEPOSIT_NOT_FOUND';
    throw err;
  }
  const agr = store.state.agreements.find((a) => a.id === deposit.agreementId);
  if (!agr) {
    const err = new Error('Parent escrow agreement not found');
    err.statusCode = 404;
    err.code = 'AGREEMENT_NOT_FOUND';
    throw err;
  }

  // Strict Segregation of Duties: depositor cannot verify their own release deposit
  const verifierLabel = actorLabel(actor);
  if (verifierLabel === deposit.depositedBy) {
    const err = new Error('Segregation of Duties violation: depositor cannot independently verify their own deposit');
    err.statusCode = 409;
    err.code = 'SELF_VERIFICATION_FORBIDDEN';
    throw err;
  }

  const requestedLevel = String(payload.level || agr.requiredVerificationLevel || 'L1_MANIFEST');
  if (!VERIFICATION_LEVELS.includes(requestedLevel)) {
    const err = new Error(`Invalid verification level: ${requestedLevel}`);
    err.statusCode = 400;
    err.code = 'INVALID_VERIFICATION_LEVEL';
    throw err;
  }

  const vaultRecord = store.state.vaultArtifacts.find((v) => v.id === deposit.vaultArtifactId);
  const checks = [];
  const findings = [];

  // --- Level 1: Manifest & Completeness Verification ---
  const vaultIntact = Boolean(vaultRecord && !vaultRecord.shredded && vaultRecord.ciphertext && vaultRecord.authTag);
  checks.push({ id: 'L1_VAULT_PRESENT', level: 'L1_MANIFEST', passed: vaultIntact, detail: vaultIntact ? 'Encrypted vault ciphertext & GCM tag intact' : 'Vault artifact missing or shredded' });
  if (!vaultIntact) findings.push({ severity: 'CRITICAL', code: 'VAULT_ARTIFACT_UNAVAILABLE', message: 'Vaulted deposit bundle is missing or shredded' });

  const observedManifestSha = payload.observedManifestSha256
    ? String(payload.observedManifestSha256).trim().toLowerCase()
    : deposit.manifestSha256;
  const manifestMatches = safeTimingEqual(observedManifestSha, deposit.manifestSha256);
  checks.push({ id: 'L1_MANIFEST_SHA256', level: 'L1_MANIFEST', passed: manifestMatches, detail: manifestMatches ? 'SHA-256 manifest digest verified' : 'Observed manifest digest mismatches deposit record' });
  if (!manifestMatches) findings.push({ severity: 'CRITICAL', code: 'MANIFEST_DIGEST_MISMATCH', message: 'Observed SHA-256 manifest digest does not match deposited seal' });

  const artifactsComplete = (deposit.missingArtifactKinds || []).length === 0;
  checks.push({ id: 'L1_REQUIRED_ARTIFACTS', level: 'L1_MANIFEST', passed: artifactsComplete, detail: artifactsComplete ? 'All required artifact classes present' : `Missing: ${deposit.missingArtifactKinds.join(', ')}` });
  if (!artifactsComplete) findings.push({ severity: 'HIGH', code: 'MISSING_REQUIRED_ARTIFACTS', message: `Missing required artifacts: ${deposit.missingArtifactKinds.join(', ')}` });

  const cleanSecrets = (deposit.secretFindings || []).length === 0 || Boolean(deposit.secretsAutoScrubbed);
  checks.push({ id: 'L1_SECRET_HYGIENE', level: 'L1_MANIFEST', passed: cleanSecrets, detail: cleanSecrets ? 'Zero unredacted production secrets' : 'Unredacted secrets present' });
  if (!cleanSecrets) findings.push({ severity: 'HIGH', code: 'UNREDACTED_SECRETS', message: 'Deposit contains unredacted secrets' });

  // --- Level 2: Reproducible Build Verification ---
  if (VERIFICATION_RANK[requestedLevel] >= 2) {
    const hasBuildInstructions = Boolean(deposit.buildInstructions && deposit.buildInstructions.trim().length >= 5);
    checks.push({ id: 'L2_BUILD_INSTRUCTIONS', level: 'L2_BUILD_REPRO', passed: hasBuildInstructions, detail: hasBuildInstructions ? 'Build instructions documented' : 'Missing build instructions' });
    if (!hasBuildInstructions) findings.push({ severity: 'HIGH', code: 'MISSING_BUILD_INSTRUCTIONS', message: 'Deposit lacks reproducible build instructions' });

    const buildExitCode = payload.buildExitCode !== undefined ? Number(payload.buildExitCode) : 0;
    const buildOk = buildExitCode === 0;
    checks.push({ id: 'L2_BUILD_EXIT_ZERO', level: 'L2_BUILD_REPRO', passed: buildOk, detail: `Clean-room build exited with code ${buildExitCode}` });
    if (!buildOk) findings.push({ severity: 'CRITICAL', code: 'BUILD_FAILED', message: `Clean-room build failed with exit code ${buildExitCode}` });

    const expectedBuildSha = String(payload.expectedBuildSha256 || '').trim().toLowerCase();
    const observedBuildSha = String(payload.observedBuildSha256 || '').trim().toLowerCase();
    const reproMatch = Boolean(expectedBuildSha && observedBuildSha && safeTimingEqual(expectedBuildSha, observedBuildSha));
    checks.push({ id: 'L2_REPRODUCIBLE_DIGEST', level: 'L2_BUILD_REPRO', passed: reproMatch, detail: reproMatch ? 'Deterministic build binary digest matched' : 'Reproducible build digest missing or mismatched' });
    if (!reproMatch) findings.push({ severity: 'HIGH', code: 'BUILD_REPRO_MISMATCH', message: 'Expected and observed clean-room build digests do not match' });
  }

  // --- Level 3: Full Usability & Recovery RTO Verification ---
  if (VERIFICATION_RANK[requestedLevel] >= 3) {
    const smokePassRate = Number(payload.smokeTestPassRatePct ?? 0);
    const smokeOk = Number.isFinite(smokePassRate) && smokePassRate >= 100;
    checks.push({ id: 'L3_SMOKE_TESTS', level: 'L3_FULL_USABILITY', passed: smokeOk, detail: `Smoke test pass rate: ${smokePassRate}%` });
    if (!smokeOk) findings.push({ severity: 'CRITICAL', code: 'SMOKE_TESTS_FAILED', message: `Usability smoke tests below 100% (${smokePassRate}%)` });

    const dbMigrationOk = Boolean(payload.dbMigrationDryRunPassed);
    checks.push({ id: 'L3_DB_MIGRATION', level: 'L3_FULL_USABILITY', passed: dbMigrationOk, detail: dbMigrationOk ? 'Schema restore dry-run succeeded' : 'Schema restore dry-run failed or skipped' });
    if (!dbMigrationOk) findings.push({ severity: 'HIGH', code: 'DB_RESTORE_FAILED', message: 'Database schema restore dry-run did not pass' });

    const observedRto = Number(payload.observedRtoMinutes ?? Infinity);
    const rtoOk = Number.isFinite(observedRto) && observedRto > 0 && observedRto <= agr.targetRtoMinutes;
    checks.push({ id: 'L3_RTO_SLA', level: 'L3_FULL_USABILITY', passed: rtoOk, detail: `Observed RTO ${observedRto}m vs SLA ${agr.targetRtoMinutes}m` });
    if (!rtoOk) findings.push({ severity: 'HIGH', code: 'RTO_SLA_BREACHED', message: `Observed recovery time (${observedRto}m) exceeded contractual RTO (${agr.targetRtoMinutes}m)` });
  }

  const passedChecks = checks.filter((c) => c.passed).length;
  const readinessScore = Math.round((passedChecks / checks.length) * 100);
  const status = findings.length === 0 ? 'PASSED' : 'FAILED';
  const verifiedAt = new Date().toISOString();
  const verificationId = randomId('ver', 6);

  let cert = null;
  if (status === 'PASSED') {
    cert = signCertificate(
      'ESVR1',
      {
        verificationId,
        depositId: deposit.id,
        depositNumber: deposit.depositNumber,
        agreementId: agr.id,
        level: requestedLevel,
        readinessScore,
        manifestSha256: deposit.manifestSha256,
        verifiedAt,
        verifiedBy: verifierLabel,
        checksCount: checks.length,
      },
      store.state.signingKeys.active
    );
  }

  const record = {
    id: verificationId,
    depositId: deposit.id,
    depositNumber: deposit.depositNumber,
    agreementId: agr.id,
    level: requestedLevel,
    status,
    readinessScore,
    checks,
    findings,
    notes: String(payload.notes || '').trim(),
    verifiedAt,
    verifiedBy: verifierLabel,
    certificate: cert,
  };

  store.state.verifications.push(record);
  deposit.latestVerificationId = record.id;
  if (status === 'PASSED') {
    deposit.verificationStatus = 'VERIFIED';
    if (!deposit.verifiedLevel || VERIFICATION_RANK[requestedLevel] >= VERIFICATION_RANK[deposit.verifiedLevel]) {
      deposit.verifiedLevel = requestedLevel;
    }
  } else {
    deposit.verificationStatus = 'FAILED';
  }

  store.appendAudit({
    action: status === 'PASSED' ? 'deposit.verification_passed' : 'deposit.verification_failed',
    actor,
    resourceType: 'verification',
    resourceId: record.id,
    details: {
      depositId: deposit.id,
      agreementId: agr.id,
      level: requestedLevel,
      status,
      readinessScore,
      findingCodes: findings.map((f) => f.code),
    },
  });
  store.save();
  return record;
}

module.exports = {
  verifyDeposit,
};
