'use strict';

const crypto = require('node:crypto');
const { appendAudit, actorLabel } = require('./security');
const { getPeriodMateriality } = require('./scoping-engine');

const VALID_LIKELIHOODS = new Set(['REMOTE', 'REASONABLY_POSSIBLE', 'PROBABLE']);
const VALID_DEFICIENCY_TYPES = new Set(['DESIGN', 'OPERATING', 'ITGC']);

/**
 * PCAOB AS 2201.62-.70 deterministic deficiency severity classifier.
 */
function classifyDeficiency(input, materiality) {
  const likelihood = String(input.likelihood || 'REASONABLY_POSSIBLE').toUpperCase();
  if (!VALID_LIKELIHOODS.has(likelihood)) {
    const err = new Error(`Invalid likelihood: ${likelihood}`);
    err.status = 400;
    err.code = 'INVALID_LIKELIHOOD';
    throw err;
  }
  const grossExposureCents = Math.max(0, Math.trunc(Number(input.maxPotentialMisstatementCents || 0)));
  const compensatingControlId = input.compensatingControlId || null;
  const compensatingEffective = Boolean(input.compensatingControlEffective && compensatingControlId);
  const compensatingCapCents =
    compensatingEffective && input.compensatingResidualCents !== undefined
      ? Math.max(0, Math.trunc(Number(input.compensatingResidualCents)))
      : grossExposureCents;

  const residualExposureCents = compensatingEffective ? Math.min(grossExposureCents, compensatingCapCents) : grossExposureCents;
  const om = materiality.overallMaterialityCents;
  const pm = materiality.performanceMaterialityCents;

  const strongIndicators = [];
  if (input.fraudBySeniorMgmt) strongIndicators.push('SENIOR_MGMT_FRAUD');
  if (input.restatementIndicator) strongIndicators.push('PRIOR_RESTATEMENT');
  if (input.ineffectiveAuditCommittee) strongIndicators.push('INEFFECTIVE_AUDIT_COMMITTEE');
  if (input.auditorIdentifiedMaterialMisstatement) strongIndicators.push('AUDITOR_IDENTIFIED_MISSTATEMENT');

  let initialSeverity = 'CONTROL_DEFICIENCY';
  if (strongIndicators.length > 0) {
    initialSeverity = 'MATERIAL_WEAKNESS';
  } else if (likelihood === 'REMOTE') {
    initialSeverity = 'CONTROL_DEFICIENCY';
  } else if (grossExposureCents >= om) {
    initialSeverity = 'MATERIAL_WEAKNESS';
  } else if (grossExposureCents >= pm || Boolean(input.prudentOfficialFlag)) {
    initialSeverity = 'SIGNIFICANT_DEFICIENCY';
  }

  let finalSeverity = initialSeverity;
  let mitigatedByCompensating = false;
  // Strong indicators (senior mgmt fraud, restatement) cannot be downgraded by compensating controls
  if (compensatingEffective && strongIndicators.length === 0) {
    if (residualExposureCents < pm && initialSeverity !== 'CONTROL_DEFICIENCY') {
      finalSeverity = input.prudentOfficialFlag ? 'SIGNIFICANT_DEFICIENCY' : 'CONTROL_DEFICIENCY';
      mitigatedByCompensating = finalSeverity !== initialSeverity;
    } else if (residualExposureCents < om && initialSeverity === 'MATERIAL_WEAKNESS') {
      finalSeverity = 'SIGNIFICANT_DEFICIENCY';
      mitigatedByCompensating = true;
    }
  }

  return {
    likelihood,
    grossExposureCents,
    residualExposureCents,
    overallMaterialityCents: om,
    performanceMaterialityCents: pm,
    strongIndicators,
    compensatingEffective,
    mitigatedByCompensating,
    initialSeverity,
    finalSeverity,
  };
}

function logDeficiency(state, input, actor = 'system') {
  const control = (state.controls || []).find((c) => c.id === input.controlId);
  if (!control) {
    const err = new Error(`Control not found: ${input.controlId}`);
    err.status = 404;
    err.code = 'CONTROL_NOT_FOUND';
    throw err;
  }
  const period = String(input.period || control.period || '2026-FY').trim();
  const deficiencyType = String(input.deficiencyType || (control.controlType === 'ITGC' ? 'ITGC' : 'OPERATING')).toUpperCase();
  if (!VALID_DEFICIENCY_TYPES.has(deficiencyType)) {
    const err = new Error(`Invalid deficiencyType: ${deficiencyType}`);
    err.status = 400;
    err.code = 'INVALID_DEFICIENCY_TYPE';
    throw err;
  }

  // Verify compensating control is actually certified EFFECTIVE in this period if claimed
  let compensatingControlEffective = false;
  const compensatingControlId = input.compensatingControlId || null;
  if (compensatingControlId) {
    const compRuns = (state.testRuns || []).filter(
      (t) => t.controlId === compensatingControlId && t.period === period && t.status === 'CERTIFIED' && t.conclusion === 'EFFECTIVE'
    );
    compensatingControlEffective = compRuns.length > 0;
  }

  const materiality = getPeriodMateriality(state, period);
  const classification = classifyDeficiency(
    {
      ...input,
      compensatingControlId,
      compensatingControlEffective,
    },
    materiality
  );

  const def = {
    id: input.id || `def_${crypto.randomBytes(5).toString('hex')}`,
    controlId: control.id,
    entityId: control.entityId,
    accountId: input.accountId || control.accountId || null,
    period,
    deficiencyType,
    title: String(input.title || `Deficiency on ${control.code}`).trim(),
    rootCause: String(input.rootCause || 'Control execution variance identified during PCAOB testing').trim(),
    remediationPlan: String(input.remediationPlan || 'Update control procedure and re-perform over operating period').trim(),
    remediationOwner: String(input.remediationOwner || control.ownerEmail).trim().toLowerCase(),
    targetRemediationDate: input.targetRemediationDate || new Date(Date.now() + 45 * 86400 * 1000).toISOString().slice(0, 10),
    compensatingControlId,
    compensatingControlEffective,
    compensatingResidualCents:
      input.compensatingResidualCents !== undefined ? Math.max(0, Math.trunc(Number(input.compensatingResidualCents))) : null,
    prudentOfficialFlag: Boolean(input.prudentOfficialFlag),
    fraudBySeniorMgmt: Boolean(input.fraudBySeniorMgmt),
    restatementIndicator: Boolean(input.restatementIndicator),
    ineffectiveAuditCommittee: Boolean(input.ineffectiveAuditCommittee),
    auditorIdentifiedMaterialMisstatement: Boolean(input.auditorIdentifiedMaterialMisstatement),
    classification,
    severity: classification.finalSeverity,
    status: 'OPEN', // OPEN | REMEDIATION_IN_PROGRESS | READY_FOR_RETEST | REMEDIATED_VERIFIED
    loggedBy: actorLabel(actor),
    loggedAt: new Date().toISOString(),
    remediationSubmittedBy: null,
    remediationSubmittedAt: null,
    retestTestRunId: null,
    verifiedBy: null,
    verifiedAt: null,
  };

  if (!Array.isArray(state.deficiencies)) state.deficiencies = [];
  state.deficiencies.push(def);

  appendAudit(state, {
    action: 'deficiency.logged',
    actor,
    entityId: def.entityId,
    targetId: def.id,
    details: {
      controlId: def.controlId,
      accountId: def.accountId,
      severity: def.severity,
      residualExposureCents: classification.residualExposureCents,
    },
  });
  return def;
}

function updateRemediation(state, deficiencyId, input, actor = 'system') {
  const def = (state.deficiencies || []).find((d) => d.id === deficiencyId);
  if (!def) {
    const err = new Error(`Deficiency not found: ${deficiencyId}`);
    err.status = 404;
    err.code = 'DEFICIENCY_NOT_FOUND';
    throw err;
  }
  if (def.status === 'REMEDIATED_VERIFIED') {
    const err = new Error('Deficiency is already remediated and independently verified');
    err.status = 409;
    err.code = 'DEFICIENCY_ALREADY_CLOSED';
    throw err;
  }
  const nextStatus = String(input.status || 'READY_FOR_RETEST').toUpperCase();
  if (!['REMEDIATION_IN_PROGRESS', 'READY_FOR_RETEST'].includes(nextStatus)) {
    const err = new Error('Use verify-retest endpoint to transition deficiency to REMEDIATED_VERIFIED');
    err.status = 400;
    err.code = 'INVALID_REMEDIATION_STATUS';
    throw err;
  }
  if (input.remediationPlan) def.remediationPlan = String(input.remediationPlan).trim();
  if (input.remediationEvidence) def.remediationEvidence = String(input.remediationEvidence).trim();
  def.status = nextStatus;
  def.remediationSubmittedBy = actorLabel(actor);
  def.remediationSubmittedAt = new Date().toISOString();

  appendAudit(state, {
    action: 'deficiency.remediation_updated',
    actor,
    entityId: def.entityId,
    targetId: def.id,
    details: { status: def.status },
  });
  return def;
}

function verifyRemediationRetest(state, deficiencyId, input, actor = 'system') {
  const def = (state.deficiencies || []).find((d) => d.id === deficiencyId);
  if (!def) {
    const err = new Error(`Deficiency not found: ${deficiencyId}`);
    err.status = 404;
    err.code = 'DEFICIENCY_NOT_FOUND';
    throw err;
  }
  if (def.status === 'REMEDIATED_VERIFIED') {
    const err = new Error('Deficiency is already remediated and verified');
    err.status = 409;
    err.code = 'DEFICIENCY_ALREADY_CLOSED';
    throw err;
  }
  const verifier = actorLabel(actor);
  if (def.remediationSubmittedBy && verifier.toLowerCase() === def.remediationSubmittedBy.toLowerCase()) {
    const err = new Error('Dual-Control SoD violation: remediation submitter cannot self-verify re-test');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  const retestRunId = String(input.retestTestRunId || '').trim();
  const retestRun = (state.testRuns || []).find(
    (t) => t.id === retestRunId && t.controlId === def.controlId && t.status === 'CERTIFIED' && t.conclusion === 'EFFECTIVE'
  );
  if (!retestRun) {
    const err = new Error('Closing a deficiency requires a certified EFFECTIVE operating-effectiveness re-test run (retestTestRunId)');
    err.status = 409;
    err.code = 'RETEST_REQUIRED';
    throw err;
  }

  def.status = 'REMEDIATED_VERIFIED';
  def.retestTestRunId = retestRun.id;
  def.verifiedBy = verifier;
  def.verifiedAt = new Date().toISOString();
  def.verificationNotes = String(input.notes || 'Independent re-test over sufficient operating period confirmed remediation').trim();

  appendAudit(state, {
    action: 'deficiency.remediated_verified',
    actor,
    entityId: def.entityId,
    targetId: def.id,
    details: { controlId: def.controlId, retestTestRunId: retestRun.id, previousSeverity: def.severity },
  });
  return def;
}

/**
 * PCAOB AS 2201.65-.68 Account-Level & ITGC Root-Cause Deficiency Aggregation Engine.
 * Detects when multiple CDs/SDs affecting the same account or ITGC combine into an Aggregated Material Weakness.
 */
function computeDeficiencyAggregation(state, period = '2026-FY', entityScope = null) {
  const materiality = getPeriodMateriality(state, period);
  const openDefs = (state.deficiencies || []).filter((d) => {
    if (d.period !== period) return false;
    if (d.status === 'REMEDIATED_VERIFIED') return false;
    if (entityScope && !entityScope.includes(d.entityId)) return false;
    return true;
  });

  const accountMap = new Map((state.accounts || []).map((a) => [a.id, a]));
  const byAccount = new Map();
  let directMaterialWeaknesses = 0;
  let openSignificantDeficiencies = 0;
  let openControlDeficiencies = 0;

  for (const d of openDefs) {
    if (d.severity === 'MATERIAL_WEAKNESS') directMaterialWeaknesses++;
    else if (d.severity === 'SIGNIFICANT_DEFICIENCY') openSignificantDeficiencies++;
    else openControlDeficiencies++;

    const key = d.accountId || `ITGC_PERVASIVE:${d.controlId}`;
    if (!byAccount.has(key)) {
      const acc = d.accountId ? accountMap.get(d.accountId) : null;
      byAccount.set(key, {
        bucketKey: key,
        accountId: d.accountId || null,
        accountName: acc ? `${acc.code} — ${acc.name}` : `Pervasive ITGC / ELC (${d.controlId})`,
        deficiencyIds: [],
        cdCount: 0,
        sdCount: 0,
        mwCount: 0,
        combinedResidualExposureCents: 0,
        aggregatedSeverity: 'CONTROL_DEFICIENCY',
        escalatedByAggregation: false,
        escalationReason: null,
      });
    }
    const bucket = byAccount.get(key);
    bucket.deficiencyIds.push(d.id);
    if (d.severity === 'MATERIAL_WEAKNESS') bucket.mwCount++;
    else if (d.severity === 'SIGNIFICANT_DEFICIENCY') bucket.sdCount++;
    else bucket.cdCount++;
    bucket.combinedResidualExposureCents += Math.trunc(Number(d.classification?.residualExposureCents || 0));
  }

  const buckets = [];
  let aggregatedMaterialWeaknesses = 0;

  for (const bucket of byAccount.values()) {
    if (bucket.mwCount > 0) {
      bucket.aggregatedSeverity = 'MATERIAL_WEAKNESS';
    } else if (bucket.combinedResidualExposureCents >= materiality.overallMaterialityCents) {
      bucket.aggregatedSeverity = 'MATERIAL_WEAKNESS';
      bucket.escalatedByAggregation = true;
      bucket.escalationReason = `Combined residual exposure (${bucket.combinedResidualExposureCents}) >= Overall Materiality (${materiality.overallMaterialityCents})`;
      aggregatedMaterialWeaknesses++;
    } else if (bucket.sdCount >= 2) {
      bucket.aggregatedSeverity = 'MATERIAL_WEAKNESS';
      bucket.escalatedByAggregation = true;
      bucket.escalationReason = `${bucket.sdCount} open Significant Deficiencies share the same FSLA/ITGC root cause`;
      aggregatedMaterialWeaknesses++;
    } else if (bucket.sdCount === 1 || bucket.combinedResidualExposureCents >= materiality.performanceMaterialityCents) {
      bucket.aggregatedSeverity = 'SIGNIFICANT_DEFICIENCY';
      if (bucket.sdCount === 0) {
        bucket.escalatedByAggregation = true;
        bucket.escalationReason = `Combined residual exposure (${bucket.combinedResidualExposureCents}) >= Performance Materiality (${materiality.performanceMaterialityCents})`;
      }
    } else {
      bucket.aggregatedSeverity = 'CONTROL_DEFICIENCY';
    }
    buckets.push(bucket);
  }

  const totalEffectiveMaterialWeaknesses = directMaterialWeaknesses + aggregatedMaterialWeaknesses;
  const icfrOpinion = totalEffectiveMaterialWeaknesses > 0 ? 'ADVERSE_MATERIAL_WEAKNESS' : 'UNQUALIFIED_EFFECTIVE';

  return {
    period,
    materiality,
    openDeficienciesCount: openDefs.length,
    directMaterialWeaknesses,
    aggregatedMaterialWeaknesses,
    totalEffectiveMaterialWeaknesses,
    openSignificantDeficiencies,
    openControlDeficiencies,
    icfrOpinion,
    buckets,
  };
}

module.exports = {
  classifyDeficiency,
  logDeficiency,
  updateRemediation,
  verifyRemediationRetest,
  computeDeficiencyAggregation,
};
