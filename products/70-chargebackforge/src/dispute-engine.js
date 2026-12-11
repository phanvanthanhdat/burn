'use strict';

const { randomId, sha256Hex, stableStringify, actorLabel, signCertificate, appendAudit } = require('./security');
const { normalizeNetwork, lookupReasonCode, evaluate3ds2LiabilityShift, evaluateDisputeRoi } = require('./network-engine');
const { evaluateVisaCe3 } = require('./ce3-engine');
const { ensureMid, computeMidVampMetrics } = require('./vamp-engine');

const VALID_EVIDENCE_TYPES = new Set([
  'CE3_HISTORICAL_LINK',
  'AVS_CVV_MATCH',
  '3DS2_AUTH_LOG',
  'EMV_CHIP_AUTH_LOG',
  'DELIVERY_POD',
  'DIGITAL_USAGE_LOG',
  'SIGNED_TOS',
  'REFUND_POLICY',
  'CUSTOMER_COMMS',
  'BILLING_DESCRIPTOR_PROOF',
]);

function evaluateEvidenceCompleteness(dispute) {
  const meta = lookupReasonCode(dispute.network, dispute.reasonCode);
  const attachedTypes = new Set((dispute.evidenceItems || []).map((e) => e.type));

  // If Visa CE 3.0 is qualified and CE3_HISTORICAL_LINK is attached (or 3DS2 shift + 3DS2_AUTH_LOG),
  // card-network rules treat the liability-shift pack as complete!
  if (dispute.ce3Result && dispute.ce3Result.qualified && attachedTypes.has('CE3_HISTORICAL_LINK')) {
    return {
      complete: true,
      completenessBps: 10000,
      required: meta.requiredEvidence,
      missingRequired: [],
      attachedTypes: Array.from(attachedTypes),
      fastTrackPath: 'VISA_CE_3_0_LIABILITY_SHIFT',
    };
  }
  if (dispute.threeDsShift && dispute.threeDsShift.liabilityShift && attachedTypes.has('3DS2_AUTH_LOG')) {
    return {
      complete: true,
      completenessBps: 10000,
      required: meta.requiredEvidence,
      missingRequired: [],
      attachedTypes: Array.from(attachedTypes),
      fastTrackPath: '3DS2_LIABILITY_SHIFT',
    };
  }

  const required = meta.requiredEvidence || [];
  const missingRequired = required.filter((reqType) => !attachedTypes.has(reqType));
  const matchedCount = required.length - missingRequired.length;
  const completenessBps =
    required.length > 0 ? Math.round((matchedCount * 10000) / required.length) : 10000;

  return {
    complete: missingRequired.length === 0,
    completenessBps,
    required,
    missingRequired,
    attachedTypes: Array.from(attachedTypes),
    fastTrackPath: null,
  };
}

function ingestDispute(state, input, actor) {
  const {
    externalDisputeId,
    externalTxId = null,
    merchantId,
    network = 'VISA',
    reasonCode,
    disputedAmountCents,
    disputeFeeCents = 1500,
    currency = 'USD',
    cardLast4 = '4242',
    cardFingerprint = '',
    customerEmail = '',
    transactionAt = null,
    respondByAt = null,
    avsMatch = false,
    cvvMatch = false,
    threeDs = null,
    footprints = {},
    narrative = '',
  } = input || {};

  if (!externalDisputeId || !merchantId || !reasonCode || disputedAmountCents === undefined) {
    const err = new Error('Dispute requires externalDisputeId, merchantId, reasonCode, and disputedAmountCents.');
    err.status = 400;
    err.code = 'INVALID_DISPUTE_INPUT';
    throw err;
  }

  const existing = state.disputes.find((d) => d.externalDisputeId === String(externalDisputeId));
  if (existing) {
    return { dispute: existing, idempotentReplay: true };
  }

  const mid = ensureMid(state, merchantId);
  const normNet = normalizeNetwork(network);
  const meta = lookupReasonCode(normNet, reasonCode);
  const nowMs = Date.now();
  const txIso = transactionAt && Number.isFinite(Date.parse(transactionAt))
    ? new Date(Date.parse(transactionAt)).toISOString()
    : new Date(nowMs - 14 * 86400000).toISOString();
  const dueIso = respondByAt && Number.isFinite(Date.parse(respondByAt))
    ? new Date(Date.parse(respondByAt)).toISOString()
    : new Date(nowMs + meta.responseDays * 86400000).toISOString();

  const vampMetrics = computeMidVampMetrics(mid);
  const threeDsShift = evaluate3ds2LiabilityShift({
    network: normNet,
    eci: threeDs && threeDs.eci,
    cavv: threeDs && threeDs.cavv,
    dsTransId: threeDs && threeDs.dsTransId,
    reasonCategory: meta.category,
  });

  const disputeId = randomId('dsp', 6);
  const prelimDispute = {
    id: disputeId,
    externalDisputeId: String(externalDisputeId),
    externalTxId: externalTxId ? String(externalTxId) : randomId('tx', 5),
    merchantId: mid.merchantId,
    network: normNet,
    reasonCode: meta.code,
    reasonTitle: meta.title,
    reasonCategory: meta.category,
    disputedAmountCents: Math.max(0, Math.round(Number(disputedAmountCents) || 0)),
    disputeFeeCents: Math.max(0, Math.round(Number(disputeFeeCents) || 0)),
    recoveredAmountCents: 0,
    currency: String(currency || mid.currency || 'USD').toUpperCase(),
    cardLast4: String(cardLast4 || '0000').slice(-4),
    cardFingerprint: String(cardFingerprint || '').trim(),
    customerEmail: String(customerEmail || '').trim(),
    transactionAt: txIso,
    respondByAt: dueIso,
    avsMatch: Boolean(avsMatch),
    cvvMatch: Boolean(cvvMatch),
    threeDs: threeDs || null,
    threeDsShift,
    footprints: {
      accountId: footprints.accountId || null,
      ipAddress: footprints.ipAddress || null,
      deviceId: footprints.deviceId || null,
      shippingAddressHash: footprints.shippingAddressHash || null,
      shippingAddress: footprints.shippingAddress || null,
    },
    narrative: String(narrative || ''),
    status: 'NEEDS_RESPONSE',
    requiresDualControl: Math.max(0, Math.round(Number(disputedAmountCents) || 0)) >= mid.highValueApprovalCents,
    evidenceItems: [],
    ce3Result: null,
    roi: null,
    completeness: null,
    preparedBy: null,
    approvedBy: null,
    submittedAt: null,
    representmentCertId: null,
    outcome: null,
    outcomeAt: null,
    acquirerNotes: [],
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
  };

  // Run automatic Visa CE 3.0 check on ingestion if eligible
  if (meta.ce3Eligible && prelimDispute.cardFingerprint) {
    const ce3 = evaluateVisaCe3(state, prelimDispute, { issueCertificate: true, actor });
    prelimDispute.ce3Result = {
      qualified: ce3.qualified,
      sharedElements: ce3.sharedElements,
      qualifyingTransactions: ce3.qualifyingTransactions,
      reasons: ce3.reasons,
      certId: ce3.certificate ? ce3.certificate.certId : null,
      evaluatedAt: ce3.evaluatedAt,
    };
    if (ce3.qualified) {
      prelimDispute.evidenceItems.push({
        id: randomId('evd', 5),
        type: 'CE3_HISTORICAL_LINK',
        summary: `Visa CE 3.0 qualified via ${ce3.qualifyingTransactions.length} undisputed settled txns sharing [${ce3.sharedElements.join(', ')}]`,
        sha256: ce3.certificate ? ce3.certificate.payloadSha256 : sha256Hex(stableStringify(ce3.qualifyingTransactions)),
        vaultArtifactId: null,
        ce3CertId: ce3.certificate ? ce3.certificate.certId : null,
        attachedAt: new Date().toISOString(),
        attachedBy: 'system:ce3-engine',
      });
    }
  }

  // Auto-attach 3DS2 auth log if cryptographic liability shift verified
  if (threeDsShift.liabilityShift) {
    prelimDispute.evidenceItems.push({
      id: randomId('evd', 5),
      type: '3DS2_AUTH_LOG',
      summary: `${threeDsShift.shiftType} (ECI ${threeDsShift.eci}, DS Trans ID ${threeDsShift.dsTransId || 'N/A'})`,
      sha256: sha256Hex(stableStringify(threeDsShift)),
      vaultArtifactId: null,
      attachedAt: new Date().toISOString(),
      attachedBy: 'system:3ds2-engine',
    });
  }

  prelimDispute.roi = evaluateDisputeRoi({
    disputedAmountCents: prelimDispute.disputedAmountCents,
    disputeFeeCents: prelimDispute.disputeFeeCents,
    reasonMeta: meta,
    ce3Qualified: Boolean(prelimDispute.ce3Result && prelimDispute.ce3Result.qualified),
    liabilityShift: threeDsShift.liabilityShift,
    avsMatch: prelimDispute.avsMatch,
    cvvMatch: prelimDispute.cvvMatch,
    vampZone: vampMetrics.visa.zone,
  });

  prelimDispute.completeness = evaluateEvidenceCompleteness(prelimDispute);

  // Increment MID monthly counters for live VAMP/ECM tracking
  if (normNet === 'VISA') {
    if (meta.category === 'FRAUD') {
      mid.monthlyStats.visaTc40FraudCount += 1;
    } else {
      mid.monthlyStats.visaTc15DisputeCount += 1;
    }
    if (prelimDispute.ce3Result && prelimDispute.ce3Result.qualified) {
      mid.monthlyStats.visaCe3DeflectedCount += 1;
    }
  } else if (normNet === 'MASTERCARD') {
    mid.monthlyStats.mcChargebackCount += 1;
  }

  state.disputes.push(prelimDispute);
  appendAudit(state, {
    actor,
    action: 'DISPUTE_INGESTED',
    resourceType: 'dispute',
    resourceId: prelimDispute.id,
    details: {
      externalDisputeId: prelimDispute.externalDisputeId,
      merchantId: prelimDispute.merchantId,
      network: prelimDispute.network,
      reasonCode: prelimDispute.reasonCode,
      disputedAmountCents: prelimDispute.disputedAmountCents,
      ce3Qualified: Boolean(prelimDispute.ce3Result && prelimDispute.ce3Result.qualified),
      recommendation: prelimDispute.roi.recommendation,
    },
  });

  return { dispute: prelimDispute, idempotentReplay: false };
}

function attachEvidence(state, disputeId, input, actor) {
  const dispute = state.disputes.find((d) => d.id === disputeId);
  if (!dispute) {
    const err = new Error(`Dispute not found: ${disputeId}`);
    err.status = 404;
    err.code = 'DISPUTE_NOT_FOUND';
    throw err;
  }
  if (['SUBMITTED', 'WON', 'LOST', 'CONCEDED'].includes(dispute.status)) {
    const err = new Error(`Cannot attach evidence while dispute is in status ${dispute.status}.`);
    err.status = 409;
    err.code = 'DISPUTE_IMMUTABLE';
    throw err;
  }

  const type = String(input.type || '').trim().toUpperCase();
  if (!VALID_EVIDENCE_TYPES.has(type)) {
    const err = new Error(`Invalid evidence type: ${type}.`);
    err.status = 400;
    err.code = 'INVALID_EVIDENCE_TYPE';
    throw err;
  }
  const summary = String(input.summary || '').trim();
  if (summary.length < 3) {
    const err = new Error('Evidence item requires a non-empty summary (>= 3 chars).');
    err.status = 400;
    err.code = 'INVALID_EVIDENCE_SUMMARY';
    throw err;
  }

  let sha256 = input.sha256 ? String(input.sha256) : sha256Hex(`${type}:${summary}:${input.content || ''}`);
  let vaultArtifactId = null;
  if (input.vaultArtifactId) {
    const artifact = state.vault && state.vault.artifacts.find((a) => a.id === input.vaultArtifactId);
    if (!artifact || artifact.shredded) {
      const err = new Error(`Vault artifact unavailable or shredded: ${input.vaultArtifactId}`);
      err.status = 404;
      err.code = 'VAULT_ARTIFACT_UNAVAILABLE';
      throw err;
    }
    vaultArtifactId = artifact.id;
    sha256 = artifact.plaintextSha256;
  }

  const item = {
    id: randomId('evd', 5),
    type,
    summary,
    sha256,
    vaultArtifactId,
    attachedAt: new Date().toISOString(),
    attachedBy: actorLabel(actor),
  };

  dispute.evidenceItems.push(item);
  if (input.narrative && String(input.narrative).trim()) {
    dispute.narrative = String(input.narrative).trim();
  }
  if (dispute.status === 'NEEDS_RESPONSE') {
    dispute.status = 'EVIDENCE_DRAFTING';
  }
  dispute.completeness = evaluateEvidenceCompleteness(dispute);

  appendAudit(state, {
    actor,
    action: 'DISPUTE_EVIDENCE_ATTACHED',
    resourceType: 'dispute',
    resourceId: dispute.id,
    details: { evidenceId: item.id, type, vaultArtifactId, completenessBps: dispute.completeness.completenessBps },
  });

  return { dispute, item };
}

function submitRepresentment(state, disputeId, options = {}, actor) {
  const dispute = state.disputes.find((d) => d.id === disputeId);
  if (!dispute) {
    const err = new Error(`Dispute not found: ${disputeId}`);
    err.status = 404;
    err.code = 'DISPUTE_NOT_FOUND';
    throw err;
  }

  const mid = ensureMid(state, dispute.merchantId);
  if (state.freeze.globalFrozen || mid.frozen) {
    const err = new Error('Representment submission blocked: processing/dispute freeze is active.');
    err.status = 423;
    err.code = 'PROCESSING_FROZEN';
    throw err;
  }

  if (['SUBMITTED', 'WON', 'LOST', 'CONCEDED'].includes(dispute.status)) {
    const err = new Error(`Dispute already finalized/submitted in status ${dispute.status}.`);
    err.status = 409;
    err.code = 'DISPUTE_ALREADY_SUBMITTED';
    throw err;
  }

  const nowMs = Date.now();
  if (Date.parse(dispute.respondByAt) < nowMs) {
    const err = new Error(`Representment deadline expired at ${dispute.respondByAt}.`);
    err.status = 409;
    err.code = 'DEADLINE_EXPIRED';
    throw err;
  }

  dispute.completeness = evaluateEvidenceCompleteness(dispute);
  if (!dispute.completeness.complete) {
    const err = new Error(
      `Representment evidence pack incomplete. Missing required artifacts: ${dispute.completeness.missingRequired.join(', ')}`
    );
    err.status = 409;
    err.code = 'EVIDENCE_INCOMPLETE';
    err.details = { missingRequired: dispute.completeness.missingRequired };
    throw err;
  }

  if (dispute.roi && dispute.roi.isNegativeEv && !options.overrideNegativeEv) {
    const err = new Error(
      `Negative EV Guard: ${dispute.roi.rationale} Pass overrideNegativeEv=true to force representment.`
    );
    err.status = 409;
    err.code = 'NEGATIVE_EV_GUARD';
    throw err;
  }

  if (options.narrative && String(options.narrative).trim()) {
    dispute.narrative = String(options.narrative).trim();
  }

  const callerLabel = actorLabel(actor);

  // High-value disputes (>= mid.highValueApprovalCents) or Pre-Arbitration require 2-step Dual-Control SoD
  if (dispute.requiresDualControl || dispute.status === 'PRE_ARBITRATION') {
    if (dispute.status !== 'PENDING_APPROVAL') {
      dispute.status = 'PENDING_APPROVAL';
      dispute.preparedBy = callerLabel;
      dispute.preparedAt = new Date().toISOString();
      appendAudit(state, {
        actor,
        action: 'REPRESENTMENT_STAGED_FOR_SOD_APPROVAL',
        resourceType: 'dispute',
        resourceId: dispute.id,
        details: {
          disputedAmountCents: dispute.disputedAmountCents,
          preparedBy: dispute.preparedBy,
        },
      });
      return { dispute, certificate: null, awaitingDualControlApproval: true };
    }

    // Second stage: approving and sealing
    if (dispute.preparedBy === callerLabel) {
      const err = new Error('Strict Segregation of Duties (SoD): preparer cannot self-approve high-value representment.');
      err.status = 409;
      err.code = 'SELF_APPROVAL_FORBIDDEN';
      throw err;
    }
    dispute.approvedBy = callerLabel;
  } else {
    dispute.preparedBy = dispute.preparedBy || callerLabel;
    dispute.approvedBy = callerLabel;
  }

  const packDigest = sha256Hex(
    stableStringify({
      disputeId: dispute.id,
      externalDisputeId: dispute.externalDisputeId,
      reasonCode: dispute.reasonCode,
      narrative: dispute.narrative,
      evidenceHashes: dispute.evidenceItems.map((e) => ({ type: e.type, sha256: e.sha256 })),
      ce3CertId: dispute.ce3Result ? dispute.ce3Result.certId : null,
    })
  );

  const cert = signCertificate(state, 'CBRE1', {
    disputeId: dispute.id,
    externalDisputeId: dispute.externalDisputeId,
    merchantId: dispute.merchantId,
    network: dispute.network,
    reasonCode: dispute.reasonCode,
    disputedAmountCents: dispute.disputedAmountCents,
    currency: dispute.currency,
    evidenceCount: dispute.evidenceItems.length,
    evidencePackSha256: packDigest,
    ce3Qualified: Boolean(dispute.ce3Result && dispute.ce3Result.qualified),
    ce3CertId: dispute.ce3Result ? dispute.ce3Result.certId : null,
    liabilityShift: Boolean(dispute.threeDsShift && dispute.threeDsShift.liabilityShift),
    preparedBy: dispute.preparedBy,
    approvedBy: dispute.approvedBy,
  });

  dispute.status = 'SUBMITTED';
  dispute.submittedAt = new Date().toISOString();
  dispute.representmentCertId = cert.certId;
  dispute.evidencePackSha256 = packDigest;

  appendAudit(state, {
    actor,
    action: 'REPRESENTMENT_SUBMITTED',
    resourceType: 'dispute',
    resourceId: dispute.id,
    details: {
      certId: cert.certId,
      evidenceCount: dispute.evidenceItems.length,
      preparedBy: dispute.preparedBy,
      approvedBy: dispute.approvedBy,
    },
  });

  return { dispute, certificate: cert, awaitingDualControlApproval: false };
}

function resolveDisputeOutcome(state, disputeId, { outcome, recoveredAmountCents, notes = '' }, actor) {
  const dispute = state.disputes.find((d) => d.id === disputeId);
  if (!dispute) {
    const err = new Error(`Dispute not found: ${disputeId}`);
    err.status = 404;
    err.code = 'DISPUTE_NOT_FOUND';
    throw err;
  }

  const normOutcome = String(outcome || '').trim().toUpperCase();
  const allowed = new Set(['WON', 'LOST', 'CONCEDED', 'PRE_ARBITRATION']);
  if (!allowed.has(normOutcome)) {
    const err = new Error(`Invalid outcome: ${normOutcome}. Expected WON, LOST, CONCEDED, or PRE_ARBITRATION.`);
    err.status = 400;
    err.code = 'INVALID_OUTCOME';
    throw err;
  }

  if ((normOutcome === 'WON' || normOutcome === 'LOST') && dispute.status !== 'SUBMITTED' && dispute.status !== 'PRE_ARBITRATION') {
    const err = new Error(`Dispute must be SUBMITTED before recording ${normOutcome} outcome.`);
    err.status = 409;
    err.code = 'DISPUTE_NOT_SUBMITTED';
    throw err;
  }

  dispute.status = normOutcome;
  dispute.outcome = normOutcome;
  dispute.outcomeAt = new Date().toISOString();
  dispute.outcomeNotes = String(notes || '');

  if (normOutcome === 'WON') {
    dispute.recoveredAmountCents =
      recoveredAmountCents !== undefined
        ? Math.max(0, Math.round(Number(recoveredAmountCents) || 0))
        : dispute.disputedAmountCents;
  } else if (normOutcome === 'PRE_ARBITRATION') {
    dispute.requiresDualControl = true;
    dispute.preparedBy = null;
    dispute.approvedBy = null;
    dispute.respondByAt = new Date(Date.now() + 10 * 86400000).toISOString();
  } else {
    dispute.recoveredAmountCents = 0;
  }

  appendAudit(state, {
    actor,
    action: 'DISPUTE_OUTCOME_RECORDED',
    resourceType: 'dispute',
    resourceId: dispute.id,
    details: {
      outcome: normOutcome,
      recoveredAmountCents: dispute.recoveredAmountCents,
    },
  });

  return dispute;
}

function computeDisputeAnalytics(state) {
  const total = state.disputes.length;
  let openCount = 0;
  let overdueCount = 0;
  let submittedCount = 0;
  let wonCount = 0;
  let lostCount = 0;
  let concededCount = 0;
  let ce3QualifiedCount = 0;
  let totalDisputedCents = 0;
  let activeExposureCents = 0;
  let totalRecoveredCents = 0;
  let totalFeesCents = 0;
  const nowMs = Date.now();

  for (const d of state.disputes) {
    totalDisputedCents += d.disputedAmountCents;
    totalFeesCents += d.disputeFeeCents;
    if (d.ce3Result && d.ce3Result.qualified) ce3QualifiedCount += 1;
    if (d.status === 'WON') {
      wonCount += 1;
      totalRecoveredCents += d.recoveredAmountCents;
    } else if (d.status === 'LOST') {
      lostCount += 1;
    } else if (d.status === 'CONCEDED') {
      concededCount += 1;
    } else if (d.status === 'SUBMITTED') {
      submittedCount += 1;
      activeExposureCents += d.disputedAmountCents;
    } else {
      openCount += 1;
      activeExposureCents += d.disputedAmountCents;
      if (Date.parse(d.respondByAt) < nowMs) {
        overdueCount += 1;
      }
    }
  }

  const decidedRepresented = wonCount + lostCount;
  const winRateBps = decidedRepresented > 0 ? Math.round((wonCount * 10000) / decidedRepresented) : 0;

  return {
    totalDisputes: total,
    openCount,
    overdueCount,
    submittedCount,
    wonCount,
    lostCount,
    concededCount,
    ce3QualifiedCount,
    winRateBps,
    totalDisputedCents,
    activeExposureCents,
    totalRecoveredCents,
    totalFeesCents,
    preDisputeDeflectedCount: state.preDisputeAlerts.filter((a) => a.action.startsWith('AUTO_REFUND')).length,
  };
}

module.exports = {
  VALID_EVIDENCE_TYPES,
  evaluateEvidenceCompleteness,
  ingestDispute,
  attachEvidence,
  submitRepresentment,
  resolveDisputeOutcome,
  computeDisputeAnalytics,
};
