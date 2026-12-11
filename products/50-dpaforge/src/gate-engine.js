'use strict';

const {
  randomId,
  normalizeSlug,
  signEd25519Certificate
} = require('./security');
const { normalizeJurisdictions, hasActiveWaiverForAgreement } = require('./dpa-engine');

function requestRedlineWaiver(store, input, actor = 'system', actorRole = 'legal_counsel') {
  const agreement = store.state.agreements.find(
    (a) => a.id === input.agreementId || a.customerSlug === normalizeSlug(input.customerSlug || '')
  );
  if (!agreement) {
    return { error: 'Agreement not found', code: 'DPA_NOT_FOUND', status: 404 };
  }
  const justification = String(input.justification || '').trim();
  if (justification.length < 10) {
    return {
      error: 'Detailed business/legal justification (>= 10 chars) is required for a redline waiver',
      code: 'WAIVER_JUSTIFICATION_REQUIRED',
      status: 400
    };
  }
  const ttlDays = Math.min(365, Math.max(1, Number(input.ttlDays || 90)));
  const requestedBy = String(input.requestedBy || actor).trim().toLowerCase();
  const now = new Date().toISOString();

  const waiver = {
    id: randomId('wvr'),
    agreementId: agreement.id,
    referenceCode: agreement.referenceCode,
    customerSlug: agreement.customerSlug,
    customerLegalName: agreement.customerLegalName,
    deviationHash: agreement.redlineEvaluation.deviationHash,
    riskTier: agreement.redlineEvaluation.riskTier,
    riskScore: agreement.redlineEvaluation.riskScore,
    findings: agreement.redlineEvaluation.findings,
    justification: justification.slice(0, 800),
    compensatingControls: String(input.compensatingControls || 'Dedicated enterprise incident escalation & annual executive review').slice(0, 400),
    ttlDays,
    status: 'pending_approval',
    requestedBy,
    requestedByRole: actorRole,
    requestedAt: now,
    approvedBy: null,
    approvedByRole: null,
    approvedAt: null,
    expiresAt: null,
    certId: null,
    certToken: null
  };

  store.state.waivers.push(waiver);
  store.appendAudit({
    action: 'redline_waiver.requested',
    actor: requestedBy,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: {
      agreementId: agreement.id,
      customerSlug: agreement.customerSlug,
      deviationHash: waiver.deviationHash,
      riskTier: waiver.riskTier
    }
  });
  store.save();
  return { waiver };
}

function decideRedlineWaiver(store, waiverId, input, actor = 'system', actorRole = 'dpo') {
  const waiver = store.state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    return { error: 'Waiver not found', code: 'WAIVER_NOT_FOUND', status: 404 };
  }
  if (waiver.status !== 'pending_approval') {
    return { error: `Waiver is already "${waiver.status}"`, code: 'WAIVER_NOT_PENDING', status: 409 };
  }

  const approverEmail = String(input.approverEmail || actor).trim().toLowerCase();
  const decision = String(input.decision || 'approve').trim().toLowerCase();
  if (decision !== 'approve' && decision !== 'reject') {
    return { error: 'decision must be "approve" or "reject"', code: 'INVALID_DECISION', status: 400 };
  }

  // Strict Dual-Control Separation of Duties (SoD) enforcement
  if (decision === 'approve' && approverEmail === String(waiver.requestedBy || '').toLowerCase()) {
    return {
      error: `Separation of Duties violation: requester "${waiver.requestedBy}" cannot approve their own redline waiver`,
      code: 'SELF_APPROVAL_FORBIDDEN',
      status: 409
    };
  }

  const now = new Date().toISOString();
  if (decision === 'reject') {
    waiver.status = 'rejected';
    waiver.approvedBy = approverEmail;
    waiver.approvedByRole = actorRole;
    waiver.approvedAt = now;
    waiver.decisionNotes = String(input.notes || 'Rejected by DPO/Legal').slice(0, 400);
    store.appendAudit({
      action: 'redline_waiver.rejected',
      actor: approverEmail,
      resourceType: 'waiver',
      resourceId: waiver.id,
      details: { agreementId: waiver.agreementId, notes: waiver.decisionNotes }
    });
    store.save();
    return { waiver };
  }

  waiver.status = 'approved';
  waiver.approvedBy = approverEmail;
  waiver.approvedByRole = actorRole;
  waiver.approvedAt = now;
  waiver.expiresAt = new Date(Date.now() + waiver.ttlDays * 86400 * 1000).toISOString();
  waiver.decisionNotes = String(input.notes || 'Approved under Dual-Control SoD').slice(0, 400);

  const signingKey = store.getActiveSigningKey();
  const cert = signEd25519Certificate(
    'DPAO1',
    {
      workspaceId: store.state.workspace.id,
      decisionKind: 'redline_sod_waiver',
      waiverId: waiver.id,
      agreementId: waiver.agreementId,
      referenceCode: waiver.referenceCode,
      customerSlug: waiver.customerSlug,
      deviationHash: waiver.deviationHash,
      riskTier: waiver.riskTier,
      riskScore: waiver.riskScore,
      requestedBy: waiver.requestedBy,
      approvedBy: waiver.approvedBy,
      approvedByRole: actorRole,
      approvedAt: now,
      expiresAt: waiver.expiresAt
    },
    signingKey
  );

  waiver.certId = cert.certId;
  waiver.certToken = cert.token;

  store.recordCertificate(cert, {
    waiverId: waiver.id,
    agreementId: waiver.agreementId,
    customerSlug: waiver.customerSlug
  });
  store.appendAudit({
    action: 'redline_waiver.approved',
    actor: approverEmail,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: {
      agreementId: waiver.agreementId,
      certId: cert.certId,
      requestedBy: waiver.requestedBy,
      approvedBy: waiver.approvedBy
    }
  });
  store.save();
  return { waiver, certificate: cert };
}

function evaluateDealComplianceGate(store, input, actor = 'system') {
  const customerSlug = normalizeSlug(input.customerSlug || '');
  const agreementId = input.agreementId || null;
  if (!customerSlug && !agreementId) {
    return { error: 'customerSlug or agreementId is required', code: 'GATE_TARGET_REQUIRED', status: 400 };
  }

  const requiredJurisdictions = input.requiredJurisdictions
    ? normalizeJurisdictions(input.requiredJurisdictions)
    : [];

  const matchingAgreements = store.state.agreements.filter((a) =>
    agreementId ? a.id === agreementId : a.customerSlug === customerSlug
  );

  // Prefer executed agreement, otherwise most recent agreement
  const executed = matchingAgreements.find((a) => a.status === 'executed');
  const agreement = executed || matchingAgreements[matchingAgreements.length - 1] || null;

  const blockers = [];
  const warnings = [];
  const nowMs = Date.now();

  if (!agreement) {
    blockers.push({
      code: 'NO_DPA_ON_FILE',
      message: `No Data Processing Agreement found for customer "${customerSlug || agreementId}".`
    });
  } else {
    if (agreement.status !== 'executed') {
      blockers.push({
        code: 'DPA_NOT_EXECUTED',
        message: `DPA ${agreement.referenceCode} is in status "${agreement.status}" (must be "executed" with Ed25519 DPAC1 seal).`,
        currentStatus: agreement.status
      });
    }
    if (agreement.expiresAt && Date.parse(agreement.expiresAt) <= nowMs) {
      blockers.push({
        code: 'DPA_EXPIRED',
        message: `DPA ${agreement.referenceCode} expired on ${agreement.expiresAt}.`
      });
    }
    if (requiredJurisdictions.length > 0) {
      const covered = new Set(agreement.jurisdictions || []);
      const missing = requiredJurisdictions.filter((j) => !covered.has(j) && !covered.has('GLOBAL'));
      if (missing.length > 0) {
        blockers.push({
          code: 'JURISDICTION_COVERAGE_MISSING',
          message: `DPA ${agreement.referenceCode} does not cover required jurisdiction(s): ${missing.join(', ')}.`,
          missingJurisdictions: missing
        });
      }
    }
    if (agreement.redlineEvaluation && agreement.redlineEvaluation.requiresSoDWaiver) {
      const waiver = hasActiveWaiverForAgreement(store, agreement);
      if (!waiver) {
        blockers.push({
          code: 'UNWAIVED_HIGH_REDLINE',
          message: `DPA ${agreement.referenceCode} has ${agreement.redlineEvaluation.riskTier} redline deviations without an active Dual-Control SoD waiver.`,
          deviationHash: agreement.redlineEvaluation.deviationHash
        });
      }
    }
    if (agreement.transferProfile && agreement.transferProfile.tiaRequired) {
      const hasTiaDoc = store.state.vaultDocuments.some(
        (d) =>
          (d.agreementId === agreement.id || d.customerSlug === agreement.customerSlug || d.scope === 'workspace') &&
          d.docType === 'tia_dossier'
      );
      if (!hasTiaDoc) {
        warnings.push({
          code: 'TIA_DOSSIER_NOT_VAULTED',
          message: 'Cross-border transfer requires a Schrems II TIA dossier vaulted in the Encrypted Legal Vault.'
        });
      }
    }
  }

  const targetSlug = agreement ? agreement.customerSlug : customerSlug;
  const openObjections = store.state.objections.filter(
    (o) => o.customerSlug === targetSlug && o.status === 'open'
  );
  if (openObjections.length > 0 && input.blockOnOpenObjection === true) {
    blockers.push({
      code: 'OPEN_SUBPROCESSOR_OBJECTION',
      message: `Customer "${targetSlug}" has ${openObjections.length} unresolved subprocessor objection(s).`,
      objectionIds: openObjections.map((o) => o.id)
    });
  } else if (openObjections.length > 0) {
    warnings.push({
      code: 'OPEN_SUBPROCESSOR_OBJECTION',
      message: `Customer "${targetSlug}" has ${openObjections.length} open subprocessor objection(s) pending DPO resolution.`
    });
  }

  const decision = blockers.length === 0 ? 'PASS' : 'BLOCKED';
  const evaluation = {
    id: randomId('gate'),
    customerSlug: targetSlug,
    agreementId: agreement ? agreement.id : null,
    referenceCode: agreement ? agreement.referenceCode : null,
    executionCertId: agreement ? agreement.executionCertId : null,
    requiredJurisdictions,
    decision,
    blockers,
    warnings,
    evaluatedBy: actor,
    evaluatedAt: new Date().toISOString()
  };

  store.state.gateEvaluations.push(evaluation);
  if (store.state.gateEvaluations.length > 200) {
    store.state.gateEvaluations.shift();
  }
  store.appendAudit({
    action: decision === 'PASS' ? 'gate.passed' : 'gate.blocked',
    actor,
    resourceType: 'deal_gate',
    resourceId: evaluation.id,
    details: {
      customerSlug: evaluation.customerSlug,
      decision,
      blockerCodes: blockers.map((b) => b.code)
    }
  });
  store.save();

  return { evaluation, passed: decision === 'PASS' };
}

module.exports = {
  requestRedlineWaiver,
  decideRedlineWaiver,
  evaluateDealComplianceGate
};
