'use strict';

const crypto = require('crypto');
const {
  randomId,
  sha256Hex,
  signCertificate,
  actorLabel,
} = require('./security');
const { decryptVaultArtifact } = require('./vault-engine');

function addUtcDays(isoDate, days) {
  const base = new Date(isoDate).getTime();
  return new Date(base + days * 24 * 60 * 60 * 1000).toISOString();
}

function requestRelease(store, payload, actor = 'system') {
  const agr = store.state.agreements.find((a) => a.id === payload.agreementId);
  if (!agr) {
    const err = new Error('Escrow agreement not found');
    err.statusCode = 404;
    err.code = 'AGREEMENT_NOT_FOUND';
    throw err;
  }

  const beneficiary = store.state.beneficiaries.find(
    (b) => b.id === payload.beneficiaryId && b.agreementId === agr.id && b.status === 'active'
  );
  if (!beneficiary) {
    const err = new Error('Active enrolled beneficiary not found for this agreement');
    err.statusCode = 404;
    err.code = 'BENEFICIARY_NOT_FOUND';
    throw err;
  }

  const triggerType = String(payload.triggerType || '').trim();
  if (!agr.releaseTriggers.includes(triggerType)) {
    const err = new Error(`Release trigger '${triggerType}' is not covered under agreement '${agr.id}'`);
    err.statusCode = 400;
    err.code = 'TRIGGER_NOT_COVERED';
    throw err;
  }

  const evidenceSummary = String(payload.evidenceSummary || '').trim();
  if (evidenceSummary.length < 10) {
    const err = new Error('Sworn evidenceSummary (>= 10 characters) is required to initiate a release trigger');
    err.statusCode = 400;
    err.code = 'EVIDENCE_SUMMARY_REQUIRED';
    throw err;
  }

  const deposits = store.state.deposits.filter((d) => d.agreementId === agr.id);
  const targetDeposit = payload.depositId
    ? deposits.find((d) => d.id === payload.depositId)
    : deposits[deposits.length - 1];
  if (!targetDeposit) {
    const err = new Error('No escrow deposit available for release under this agreement');
    err.statusCode = 409;
    err.code = 'NO_DEPOSIT_AVAILABLE';
    throw err;
  }

  const requestedAt = payload.requestedAt ? new Date(payload.requestedAt).toISOString() : new Date().toISOString();
  const noticeDeadlineAt = addUtcDays(requestedAt, agr.disputeWindowDays);
  const reqRecord = {
    id: randomId('rel', 6),
    releaseNumber: store.nextReleaseNumber(),
    agreementId: agr.id,
    beneficiaryId: beneficiary.id,
    beneficiaryName: beneficiary.organizationName,
    depositId: targetDeposit.id,
    depositNumber: targetDeposit.depositNumber,
    triggerType,
    evidenceSummary,
    status: 'PENDING_NOTICE',
    requestedAt,
    requestedBy: actorLabel(actor),
    disputeWindowDays: agr.disputeWindowDays,
    noticeDeadlineAt,
    depositorConsented: false,
    objection: null,
    arbitration: null,
    executedAt: null,
    executedBy: null,
    releaseLinkId: null,
    certificate: null,
  };

  // Automatically enable Agreement Legal Hold upon live release trigger filing
  agr.legalHold = true;
  agr.legalHoldReason = `Automatic legal hold for release request ${reqRecord.releaseNumber} (${triggerType})`;
  agr.updatedAt = new Date().toISOString();

  store.state.releaseRequests.push(reqRecord);
  store.appendAudit({
    action: 'release.requested',
    actor,
    resourceType: 'release_request',
    resourceId: reqRecord.id,
    details: {
      releaseNumber: reqRecord.releaseNumber,
      agreementId: agr.id,
      beneficiaryId: beneficiary.id,
      triggerType,
      noticeDeadlineAt,
      legalHoldActivated: true,
    },
  });
  store.save();
  return reqRecord;
}

function submitDepositorObjection(store, releaseId, payload, actor = 'system') {
  const reqRecord = store.state.releaseRequests.find((r) => r.id === releaseId);
  if (!reqRecord) {
    const err = new Error('Release request not found');
    err.statusCode = 404;
    err.code = 'RELEASE_NOT_FOUND';
    throw err;
  }
  if (reqRecord.status !== 'PENDING_NOTICE') {
    const err = new Error(`Cannot file objection when release status is '${reqRecord.status}'`);
    err.statusCode = 409;
    err.code = 'INVALID_RELEASE_STATE';
    throw err;
  }
  const nowMs = payload.nowIso ? new Date(payload.nowIso).getTime() : Date.now();
  if (nowMs > new Date(reqRecord.noticeDeadlineAt).getTime()) {
    const err = new Error('Statutory dispute notice window has expired — objection cannot be filed');
    err.statusCode = 409;
    err.code = 'DISPUTE_WINDOW_EXPIRED';
    throw err;
  }
  const counterEvidence = String(payload.counterEvidence || '').trim();
  if (counterEvidence.length < 10) {
    const err = new Error('Formal counterEvidence (>= 10 characters) is required for depositor objection');
    err.statusCode = 400;
    err.code = 'COUNTER_EVIDENCE_REQUIRED';
    throw err;
  }

  reqRecord.status = 'DISPUTED';
  reqRecord.objection = {
    filedAt: new Date(nowMs).toISOString(),
    filedBy: actorLabel(actor),
    counterEvidence,
  };

  store.appendAudit({
    action: 'release.objection_filed',
    actor,
    resourceType: 'release_request',
    resourceId: reqRecord.id,
    details: { releaseNumber: reqRecord.releaseNumber, agreementId: reqRecord.agreementId },
  });
  store.save();
  return reqRecord;
}

function resolveArbitration(store, releaseId, payload, actor = 'system') {
  const reqRecord = store.state.releaseRequests.find((r) => r.id === releaseId);
  if (!reqRecord) {
    const err = new Error('Release request not found');
    err.statusCode = 404;
    err.code = 'RELEASE_NOT_FOUND';
    throw err;
  }
  if (reqRecord.status !== 'DISPUTED') {
    const err = new Error(`Arbitration resolution only applies to DISPUTED requests (current: ${reqRecord.status})`);
    err.statusCode = 409;
    err.code = 'RELEASE_NOT_DISPUTED';
    throw err;
  }

  const resolverLabel = actorLabel(actor);
  if (resolverLabel === reqRecord.requestedBy || (reqRecord.objection && resolverLabel === reqRecord.objection.filedBy)) {
    const err = new Error('Segregation of Duties violation: arbitrator must be independent of requester and objector');
    err.statusCode = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const ruling = String(payload.ruling || '').trim().toLowerCase();
  if (!['grant', 'deny'].includes(ruling)) {
    const err = new Error("Arbitration ruling must be 'grant' or 'deny'");
    err.statusCode = 400;
    err.code = 'INVALID_ARBITRATION_RULING';
    throw err;
  }
  const caseReference = String(payload.caseReference || '').trim();
  if (caseReference.length < 4) {
    const err = new Error('Arbitration caseReference (>= 4 chars) is required');
    err.statusCode = 400;
    err.code = 'CASE_REFERENCE_REQUIRED';
    throw err;
  }

  reqRecord.arbitration = {
    ruling,
    caseReference,
    notes: String(payload.notes || '').trim(),
    decidedAt: new Date().toISOString(),
    decidedBy: resolverLabel,
  };
  reqRecord.status = ruling === 'grant' ? 'ARBITRATION_GRANTED' : 'DENIED';

  store.appendAudit({
    action: 'release.arbitration_resolved',
    actor,
    resourceType: 'release_request',
    resourceId: reqRecord.id,
    details: { releaseNumber: reqRecord.releaseNumber, ruling, caseReference },
  });
  store.save();
  return reqRecord;
}

function executeRelease(store, releaseId, payload = {}, actor = 'system') {
  const reqRecord = store.state.releaseRequests.find((r) => r.id === releaseId);
  if (!reqRecord) {
    const err = new Error('Release request not found');
    err.statusCode = 404;
    err.code = 'RELEASE_NOT_FOUND';
    throw err;
  }

  if (reqRecord.status === 'RELEASED') {
    const err = new Error('Release request has already been executed');
    err.statusCode = 409;
    err.code = 'ALREADY_RELEASED';
    throw err;
  }
  if (reqRecord.status === 'DENIED') {
    const err = new Error('Release request was denied by arbitration');
    err.statusCode = 409;
    err.code = 'RELEASE_DENIED';
    throw err;
  }
  if (reqRecord.status === 'DISPUTED') {
    const err = new Error('Release request is DISPUTED and requires independent arbitration ruling before execution');
    err.statusCode = 409;
    err.code = 'RELEASE_DISPUTED';
    throw err;
  }

  const executorLabel = actorLabel(actor);
  if (executorLabel === reqRecord.requestedBy) {
    const err = new Error('Segregation of Duties violation: release requester cannot execute their own release');
    err.statusCode = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const nowMs = payload.nowIso ? new Date(payload.nowIso).getTime() : Date.now();
  const windowOpen = nowMs < new Date(reqRecord.noticeDeadlineAt).getTime();
  const depositorConsented = Boolean(payload.depositorConsented || reqRecord.depositorConsented);

  if (reqRecord.status === 'PENDING_NOTICE' && windowOpen && !depositorConsented) {
    const err = new Error(`Statutory dispute window active until ${reqRecord.noticeDeadlineAt} — cannot release early without depositor consent`);
    err.statusCode = 409;
    err.code = 'DISPUTE_WINDOW_ACTIVE';
    throw err;
  }

  const deposit = store.state.deposits.find((d) => d.id === reqRecord.depositId);
  if (!deposit) {
    const err = new Error('Target escrow deposit not found');
    err.statusCode = 404;
    err.code = 'DEPOSIT_NOT_FOUND';
    throw err;
  }

  // Verify vault decryptability (and enforce Shamir 2-of-3 split-custody quorum if enabled!)
  const decrypted = decryptVaultArtifact(store, deposit.vaultArtifactId, {
    reason: `Authorized Escrow Release Execution ${reqRecord.releaseNumber} for ${reqRecord.beneficiaryName}`,
    custodianShares: payload.custodianShares || null,
    actor,
    asBuffer: true,
  });

  const executedAt = new Date(nowMs).toISOString();
  const cert = signCertificate(
    'ESRL1',
    {
      releaseId: reqRecord.id,
      releaseNumber: reqRecord.releaseNumber,
      agreementId: reqRecord.agreementId,
      beneficiaryId: reqRecord.beneficiaryId,
      beneficiaryName: reqRecord.beneficiaryName,
      depositId: deposit.id,
      depositNumber: deposit.depositNumber,
      manifestSha256: deposit.manifestSha256,
      triggerType: reqRecord.triggerType,
      basis: reqRecord.status === 'ARBITRATION_GRANTED'
        ? `arbitration:${reqRecord.arbitration.caseReference}`
        : depositorConsented
          ? 'depositor_written_consent'
          : 'statutory_notice_window_elapsed',
      splitCustodyQuorumVerified: Boolean(deposit.splitCustody && deposit.splitCustody.enabled),
      executedAt,
      executedBy: executorLabel,
    },
    store.state.signingKeys.active
  );

  // Issue burn-after-N expiring continuity package download link
  const rawToken = `esrel_${crypto.randomBytes(24).toString('hex')}`;
  const ttlHours = Math.max(1, Math.min(168, Number(payload.ttlHours ?? 48)));
  const maxDownloads = Math.max(1, Math.min(10, Number(payload.maxDownloads ?? 2)));
  const link = {
    id: randomId('rlnk', 6),
    tokenHash: sha256Hex(rawToken),
    releaseId: reqRecord.id,
    releaseNumber: reqRecord.releaseNumber,
    agreementId: reqRecord.agreementId,
    beneficiaryId: reqRecord.beneficiaryId,
    depositId: deposit.id,
    vaultArtifactId: deposit.vaultArtifactId,
    payloadBase64: decrypted.contentBuffer.toString('base64'),
    payloadSha256: sha256Hex(decrypted.contentBuffer),
    watermark: `RELEASED TO ${reqRecord.beneficiaryName} | ${reqRecord.releaseNumber} | ${executedAt}`,
    maxDownloads,
    downloadCount: 0,
    revoked: false,
    expiresAt: new Date(nowMs + ttlHours * 3600 * 1000).toISOString(),
    createdAt: executedAt,
    createdBy: executorLabel,
  };
  store.state.releaseLinks.push(link);

  reqRecord.status = 'RELEASED';
  reqRecord.depositorConsented = depositorConsented;
  reqRecord.executedAt = executedAt;
  reqRecord.executedBy = executorLabel;
  reqRecord.releaseLinkId = link.id;
  reqRecord.certificate = cert;

  store.appendAudit({
    action: 'release.executed',
    actor,
    resourceType: 'release_request',
    resourceId: reqRecord.id,
    details: {
      releaseNumber: reqRecord.releaseNumber,
      agreementId: reqRecord.agreementId,
      beneficiaryId: reqRecord.beneficiaryId,
      certId: cert.certId,
      releaseLinkId: link.id,
    },
  });
  store.save();

  return {
    release: reqRecord,
    certificate: cert,
    downloadLink: {
      id: link.id,
      token: rawToken,
      downloadPath: `/api/release-downloads/${rawToken}`,
      watermark: link.watermark,
      maxDownloads: link.maxDownloads,
      expiresAt: link.expiresAt,
      payloadSha256: link.payloadSha256,
    },
  };
}

function consumeReleaseDownload(store, rawToken) {
  const tokenHash = sha256Hex(String(rawToken || ''));
  const link = store.state.releaseLinks.find((l) => l.tokenHash === tokenHash);
  if (!link) {
    const err = new Error('Release continuity package link not found');
    err.statusCode = 404;
    err.code = 'RELEASE_LINK_NOT_FOUND';
    throw err;
  }
  if (link.revoked) {
    const err = new Error('Release continuity package link has been revoked');
    err.statusCode = 410;
    err.code = 'RELEASE_LINK_REVOKED';
    throw err;
  }
  if (Date.now() > new Date(link.expiresAt).getTime()) {
    const err = new Error('Release continuity package link has expired');
    err.statusCode = 410;
    err.code = 'RELEASE_LINK_EXPIRED';
    throw err;
  }
  if (link.downloadCount >= link.maxDownloads) {
    const err = new Error('Release continuity package burn-after-N download cap reached');
    err.statusCode = 410;
    err.code = 'RELEASE_LINK_EXHAUSTED';
    throw err;
  }

  link.downloadCount += 1;
  store.appendAudit({
    action: 'release.package_downloaded',
    actor: `beneficiary:${link.beneficiaryId}`,
    resourceType: 'release_link',
    resourceId: link.id,
    details: {
      releaseNumber: link.releaseNumber,
      downloadCount: link.downloadCount,
      maxDownloads: link.maxDownloads,
    },
  });
  store.save();

  return {
    buffer: Buffer.from(link.payloadBase64, 'base64'),
    filename: `${link.releaseNumber}-continuity-bundle.json`,
    watermark: link.watermark,
    payloadSha256: link.payloadSha256,
    remainingDownloads: link.maxDownloads - link.downloadCount,
  };
}

module.exports = {
  requestRelease,
  submitDepositorObjection,
  resolveArbitration,
  executeRelease,
  consumeReleaseDownload,
};
