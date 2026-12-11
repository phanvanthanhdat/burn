'use strict';

const {
  randomId,
  sha256Hex,
  canonicalJson,
  scanSecretsInText,
  scrubSecretsDeep,
  signCertificate,
  actorLabel,
} = require('./security');
const { storeVaultArtifact } = require('./vault-engine');
const { ARTIFACT_KINDS } = require('./agreement-engine');

function normalizeManifestFiles(files) {
  if (!Array.isArray(files) || files.length === 0) {
    const err = new Error('Deposit must contain at least one file entry in files[]');
    err.statusCode = 400;
    err.code = 'EMPTY_DEPOSIT_MANIFEST';
    throw err;
  }
  const seen = new Set();
  const normalized = [];
  for (const raw of files) {
    const filePath = String(raw && raw.path ? raw.path : '').trim().replace(/\\/g, '/').replace(/^\/+/, '');
    if (!filePath || filePath.includes('..')) {
      const err = new Error(`Invalid or unsafe deposit file path: '${filePath}'`);
      err.statusCode = 400;
      err.code = 'UNSAFE_FILE_PATH';
      throw err;
    }
    if (seen.has(filePath)) {
      const err = new Error(`Duplicate file path in deposit manifest: '${filePath}'`);
      err.statusCode = 400;
      err.code = 'DUPLICATE_MANIFEST_PATH';
      throw err;
    }
    seen.add(filePath);
    const hasContent = raw.content !== undefined && raw.content !== null;
    const contentStr = hasContent ? String(raw.content) : null;
    const computedSha = hasContent ? sha256Hex(contentStr) : String(raw.sha256 || '').trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(computedSha)) {
      const err = new Error(`File '${filePath}' requires content or a valid 64-hex sha256 digest`);
      err.statusCode = 400;
      err.code = 'INVALID_FILE_DIGEST';
      throw err;
    }
    const sizeBytes = hasContent ? Buffer.byteLength(contentStr, 'utf8') : Math.max(0, Number(raw.sizeBytes || 0));
    const artifactKind = ARTIFACT_KINDS.includes(String(raw.artifactKind || ''))
      ? String(raw.artifactKind)
      : inferArtifactKind(filePath);

    normalized.push({
      path: filePath,
      artifactKind,
      sha256: computedSha,
      sizeBytes,
      content: contentStr,
    });
  }
  normalized.sort((a, b) => a.path.localeCompare(b.path));
  return normalized;
}

function inferArtifactKind(filePath) {
  const lower = filePath.toLowerCase();
  if (lower.includes('schema') || lower.endsWith('.sql') || lower.includes('migration')) return 'db_schema';
  if (lower.includes('runbook') || lower.includes('deploy') || lower.includes('terraform') || lower.includes('helm') || lower.includes('docker')) return 'deploy_runbook';
  if (lower.includes('sbom') || lower.includes('cyclonedx') || lower.includes('spdx')) return 'container_sbom';
  if (lower.includes('package-lock') || lower.includes('manifest') || lower.includes('build') || lower.includes('cargo.lock') || lower.includes('go.sum')) return 'build_manifest';
  return 'source_archive';
}

function computeManifestDiff(prevFiles, currFiles) {
  const prevMap = new Map((prevFiles || []).map((f) => [f.path, f.sha256]));
  const currMap = new Map((currFiles || []).map((f) => [f.path, f.sha256]));

  const added = [];
  const modified = [];
  const unchanged = [];
  const removed = [];

  for (const [p, hash] of currMap.entries()) {
    if (!prevMap.has(p)) {
      added.push(p);
    } else if (prevMap.get(p) !== hash) {
      modified.push(p);
    } else {
      unchanged.push(p);
    }
  }
  for (const p of prevMap.keys()) {
    if (!currMap.has(p)) {
      removed.push(p);
    }
  }
  return {
    addedCount: added.length,
    modifiedCount: modified.length,
    removedCount: removed.length,
    unchangedCount: unchanged.length,
    isIdenticalToPrevious: prevFiles && prevFiles.length > 0 && added.length === 0 && modified.length === 0 && removed.length === 0,
    added: added.slice(0, 50),
    modified: modified.slice(0, 50),
    removed: removed.slice(0, 50),
  };
}

function submitDeposit(store, payload, actor = 'system') {
  if (store.state.workspaceFreeze && store.state.workspaceFreeze.frozen) {
    const err = new Error(`Workspace is frozen: ${store.state.workspaceFreeze.reason || 'freeze active'}`);
    err.statusCode = 423;
    err.code = 'WORKSPACE_FROZEN';
    throw err;
  }

  const agr = store.state.agreements.find((a) => a.id === payload.agreementId);
  if (!agr) {
    const err = new Error('Escrow agreement not found');
    err.statusCode = 404;
    err.code = 'AGREEMENT_NOT_FOUND';
    throw err;
  }

  const agrFreeze = store.state.agreementFreezes && store.state.agreementFreezes[agr.id];
  if (agrFreeze && agrFreeze.frozen) {
    const err = new Error(`Agreement '${agr.id}' is frozen: ${agrFreeze.reason || 'freeze active'}`);
    err.statusCode = 423;
    err.code = 'AGREEMENT_FROZEN';
    throw err;
  }

  const releaseTag = String(payload.releaseTag || '').trim();
  const gitCommitSha = String(payload.gitCommitSha || '').trim();
  if (!releaseTag || gitCommitSha.length < 7) {
    const err = new Error('releaseTag and gitCommitSha (>= 7 chars) are required');
    err.statusCode = 400;
    err.code = 'INVALID_DEPOSIT_METADATA';
    throw err;
  }

  const normalizedFiles = normalizeManifestFiles(payload.files);
  const secretFindings = [];
  const allowScrubbedSecrets = Boolean(payload.autoScrubSecrets);
  const cleanedFilesForVault = [];

  for (const f of normalizedFiles) {
    let vaultContent = f.content;
    if (f.content !== null) {
      const hits = scanSecretsInText(f.content);
      if (hits.length > 0) {
        for (const h of hits) {
          secretFindings.push({ path: f.path, type: h.type, fingerprint: h.fingerprint });
        }
        if (allowScrubbedSecrets) {
          const scrubbed = scrubSecretsDeep(f.content);
          vaultContent = scrubbed.sanitized;
        }
      }
    }
    cleanedFilesForVault.push({
      path: f.path,
      artifactKind: f.artifactKind,
      sha256: vaultContent !== null ? sha256Hex(vaultContent) : f.sha256,
      sizeBytes: vaultContent !== null ? Buffer.byteLength(vaultContent, 'utf8') : f.sizeBytes,
      content: vaultContent,
    });
  }

  if (secretFindings.length > 0 && !allowScrubbedSecrets) {
    const err = new Error(`Deposit blocked: ${secretFindings.length} raw production secret(s) detected in source files`);
    err.statusCode = 422;
    err.code = 'DEPOSIT_CONTAINS_SECRETS';
    err.details = { secretFindings };
    throw err;
  }

  const manifestEntries = cleanedFilesForVault.map((f) => ({
    path: f.path,
    artifactKind: f.artifactKind,
    sha256: f.sha256,
    sizeBytes: f.sizeBytes,
  }));
  const manifestSha256 = sha256Hex(canonicalJson(manifestEntries));
  const totalSizeBytes = manifestEntries.reduce((sum, f) => sum + f.sizeBytes, 0);
  const coveredArtifactKinds = Array.from(new Set(manifestEntries.map((f) => f.artifactKind)));
  const missingArtifactKinds = agr.requiredArtifactKinds.filter((k) => !coveredArtifactKinds.includes(k));

  const prevDeposits = store.state.deposits.filter((d) => d.agreementId === agr.id);
  const previousDeposit = prevDeposits.length > 0 ? prevDeposits[prevDeposits.length - 1] : null;
  const manifestDiff = computeManifestDiff(previousDeposit ? previousDeposit.manifest : [], manifestEntries);

  const depositId = randomId('dep', 6);
  const depositNumber = store.nextDepositNumber();
  const depositedAt = payload.depositedAt ? new Date(payload.depositedAt).toISOString() : new Date().toISOString();

  // Encrypt full deposit payload into AES-256-GCM AAD Vault (with Shamir split custody if agreement requires it)
  const bundleJson = JSON.stringify({
    depositId,
    depositNumber,
    agreementId: agr.id,
    releaseTag,
    gitCommitSha,
    buildInstructions: String(payload.buildInstructions || ''),
    dependencies: Array.isArray(payload.dependencies) ? payload.dependencies : [],
    files: cleanedFilesForVault,
  });

  const vaultResult = storeVaultArtifact(store, {
    title: `${depositNumber} — ${agr.applicationName} ${releaseTag}`,
    kind: 'deposit_bundle',
    agreementId: agr.id,
    depositId,
    contentType: 'application/json',
    content: bundleJson,
    splitCustody: agr.splitCustody,
    threshold: agr.splitThreshold || 2,
    totalShares: agr.splitTotalShares || 3,
    actor,
  });

  const depositCert = signCertificate(
    'ESDP1',
    {
      depositId,
      depositNumber,
      agreementId: agr.id,
      applicationName: agr.applicationName,
      depositorName: agr.depositorName,
      releaseTag,
      gitCommitSha,
      manifestSha256,
      fileCount: manifestEntries.length,
      totalSizeBytes,
      coveredArtifactKinds,
      missingArtifactKinds,
      vaultArtifactId: vaultResult.artifact.id,
      splitCustodyEnabled: agr.splitCustody,
      secretsScrubbedCount: secretFindings.length,
      depositedAt,
      depositedBy: actorLabel(actor),
    },
    store.state.signingKeys.active
  );

  const deposit = {
    id: depositId,
    depositNumber,
    agreementId: agr.id,
    releaseTag,
    gitCommitSha,
    buildInstructions: String(payload.buildInstructions || ''),
    dependencies: Array.isArray(payload.dependencies) ? payload.dependencies.map(String) : [],
    manifest: manifestEntries,
    manifestSha256,
    fileCount: manifestEntries.length,
    totalSizeBytes,
    coveredArtifactKinds,
    missingArtifactKinds,
    manifestDiff,
    secretFindings,
    secretsAutoScrubbed: allowScrubbedSecrets && secretFindings.length > 0,
    vaultArtifactId: vaultResult.artifact.id,
    splitCustody: vaultResult.artifact.splitCustody,
    verificationStatus: 'PENDING_VERIFICATION',
    verifiedLevel: null,
    latestVerificationId: null,
    depositedAt,
    depositedBy: actorLabel(actor),
    certificate: depositCert,
  };

  store.state.deposits.push(deposit);
  store.appendAudit({
    action: 'deposit.submitted',
    actor,
    resourceType: 'deposit',
    resourceId: deposit.id,
    details: {
      depositNumber: deposit.depositNumber,
      agreementId: agr.id,
      releaseTag,
      manifestSha256,
      fileCount: deposit.fileCount,
      splitCustody: agr.splitCustody,
      secretsAutoScrubbed: deposit.secretsAutoScrubbed,
    },
  });
  store.save();

  return {
    deposit,
    vaultArtifact: vaultResult.artifact,
    custodianShares: vaultResult.custodianShares,
  };
}

module.exports = {
  normalizeManifestFiles,
  computeManifestDiff,
  submitDeposit,
};
