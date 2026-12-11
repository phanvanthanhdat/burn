'use strict';

const crypto = require('node:crypto');
const { appendAudit, signCertificate, actorLabel } = require('./security');

// Deterministic PCAOB AS 2201 / Big-4 Standard Attribute Sample-Size Matrix
const SAMPLE_MATRIX = {
  ANNUAL: { LOW: 1, MODERATE: 1, HIGH: 1 },
  QUARTERLY: { LOW: 2, MODERATE: 2, HIGH: 2 },
  MONTHLY: { LOW: 2, MODERATE: 3, HIGH: 5 },
  WEEKLY: { LOW: 5, MODERATE: 8, HIGH: 15 },
  DAILY: { LOW: 15, MODERATE: 25, HIGH: 40 },
  MULTIPLE_DAILY: { LOW: 25, MODERATE: 40, HIGH: 60 },
  AUTOMATED: { LOW: 1, MODERATE: 1, HIGH: 1 },
};

const EXPANSION_INCREMENTS = {
  LOW: 15,
  MODERATE: 25,
  HIGH: 0, // Zero-tolerance: high-risk controls cannot expand on exception — immediate deficiency
};

/**
 * Computes deterministic PCAOB AS 2201 sample size, ITGC reliance escalation,
 * interim-to-year-end roll-forward count, and exception expansion rules.
 */
function computePcaobSampleSize(input = {}) {
  const frequency = String(input.frequency || 'MONTHLY').toUpperCase();
  const riskRating = String(input.riskRating || 'MODERATE').toUpperCase();
  const controlType = String(input.controlType || 'MANUAL').toUpperCase();
  const itgcEffective = input.itgcEffective !== false;
  const populationSize = input.populationSize !== undefined ? Math.trunc(Number(input.populationSize)) : null;
  const rollForwardMonths = Math.max(0, Math.min(6, Math.trunc(Number(input.rollForwardMonths || 0))));

  if (!SAMPLE_MATRIX[frequency]) {
    const err = new Error(`Unsupported control frequency for PCAOB sampling: ${frequency}`);
    err.status = 400;
    err.code = 'INVALID_FREQUENCY';
    throw err;
  }
  if (!['LOW', 'MODERATE', 'HIGH'].includes(riskRating)) {
    const err = new Error(`Unsupported riskRating for PCAOB sampling: ${riskRating}`);
    err.status = 400;
    err.code = 'INVALID_RISK_RATING';
    throw err;
  }

  let effectiveFrequency = frequency;
  let itgcEscalated = false;
  let rationale = `Standard PCAOB AS 2201 attribute sample for ${frequency} (${riskRating} risk)`;

  // Critical PCAOB rule: Test-of-One for automated controls requires effective ITGCs!
  if ((controlType === 'AUTOMATED' || frequency === 'AUTOMATED') && !itgcEffective) {
    effectiveFrequency = 'MULTIPLE_DAILY';
    itgcEscalated = true;
    rationale = 'ITGC reliance failed/untested: Automated Test-of-One disallowed — escalated to manual transactional sample size';
  }

  let baseSampleSize = SAMPLE_MATRIX[effectiveFrequency][riskRating];
  if (populationSize !== null && Number.isFinite(populationSize) && populationSize > 0 && populationSize < baseSampleSize) {
    baseSampleSize = populationSize;
    rationale += ` (capped at 100% of population = ${populationSize})`;
  }

  // Interim-to-year-end roll-forward sample (PCAOB AS 2201.55-.56)
  let rollForwardSampleSize = 0;
  if (rollForwardMonths > 0) {
    if (effectiveFrequency === 'AUTOMATED') {
      rollForwardSampleSize = 1; // confirm no unapproved code changes via ITGC change log
    } else if (effectiveFrequency === 'ANNUAL') {
      rollForwardSampleSize = 0;
    } else if (effectiveFrequency === 'QUARTERLY') {
      rollForwardSampleSize = 1;
    } else {
      const scaled = Math.ceil((baseSampleSize * rollForwardMonths) / 12);
      const riskFloor = riskRating === 'HIGH' ? 3 : riskRating === 'MODERATE' ? 2 : 1;
      rollForwardSampleSize = Math.max(riskFloor, scaled);
    }
  }

  const expansionAllowed = riskRating !== 'HIGH' && effectiveFrequency !== 'ANNUAL';
  const expansionAddCount = expansionAllowed ? EXPANSION_INCREMENTS[riskRating] : 0;

  return {
    frequency,
    effectiveFrequency,
    riskRating,
    controlType,
    itgcEffective,
    itgcEscalated,
    baseSampleSize,
    rollForwardMonths,
    rollForwardSampleSize,
    totalRequiredSampleSize: baseSampleSize + rollForwardSampleSize,
    expansionAllowed,
    expansionAddCount,
    rationale,
  };
}

function areItgcDependenciesEffective(state, control, period) {
  const deps = Array.isArray(control.itgcDependencyIds) ? control.itgcDependencyIds : [];
  if (deps.length === 0) return { effective: true, failedIds: [] };
  const failedIds = [];
  for (const depId of deps) {
    const depTests = (state.testRuns || []).filter(
      (t) => t.controlId === depId && t.period === period && t.status === 'CERTIFIED'
    );
    const latest = depTests[depTests.length - 1];
    if (!latest || latest.conclusion !== 'EFFECTIVE') {
      failedIds.push(depId);
    }
  }
  return { effective: failedIds.length === 0, failedIds };
}

function recordWalkthrough(state, input, actor = 'system') {
  const control = (state.controls || []).find((c) => c.id === input.controlId);
  if (!control) {
    const err = new Error(`Control not found: ${input.controlId}`);
    err.status = 404;
    err.code = 'CONTROL_NOT_FOUND';
    throw err;
  }
  const period = String(input.period || control.period || '2026-FY').trim();
  const designConclusion = String(input.designConclusion || 'EFFECTIVE').toUpperCase();
  if (!['EFFECTIVE', 'DESIGN_DEFICIENCY'].includes(designConclusion)) {
    const err = new Error(`Invalid designConclusion: ${designConclusion}`);
    err.status = 400;
    err.code = 'INVALID_DESIGN_CONCLUSION';
    throw err;
  }
  const preparer = actorLabel(actor);
  const wt = {
    id: input.id || `wt_${crypto.randomBytes(5).toString('hex')}`,
    controlId: control.id,
    entityId: control.entityId,
    period,
    walkthroughDate: input.walkthroughDate || new Date().toISOString().slice(0, 10),
    transactionRef: String(input.transactionRef || 'TXN-WT-001').trim(),
    narrative: String(input.narrative || 'End-to-end inquiry, observation, inspection, and re-performance verified.').trim(),
    ipeVerified: Boolean(input.ipeVerified),
    evidenceArtifactIds: Array.isArray(input.evidenceArtifactIds) ? [...input.evidenceArtifactIds] : [],
    designConclusion,
    status: 'PENDING_REVIEW',
    preparedBy: preparer,
    preparedAt: new Date().toISOString(),
    reviewedBy: null,
    reviewedAt: null,
    certificate: null,
  };
  if (!Array.isArray(state.walkthroughs)) state.walkthroughs = [];
  state.walkthroughs.push(wt);
  appendAudit(state, {
    action: 'walkthrough.recorded',
    actor,
    entityId: wt.entityId,
    targetId: wt.id,
    details: { controlId: wt.controlId, period: wt.period, designConclusion: wt.designConclusion },
  });
  return wt;
}

function reviewWalkthrough(state, walkthroughId, input, actor = 'system') {
  const wt = (state.walkthroughs || []).find((w) => w.id === walkthroughId);
  if (!wt) {
    const err = new Error(`Walkthrough not found: ${walkthroughId}`);
    err.status = 404;
    err.code = 'WALKTHROUGH_NOT_FOUND';
    throw err;
  }
  if (wt.status === 'CERTIFIED') {
    const err = new Error('Walkthrough is already certified');
    err.status = 409;
    err.code = 'WALKTHROUGH_ALREADY_CERTIFIED';
    throw err;
  }
  const reviewer = actorLabel(actor);
  if (reviewer.toLowerCase() === String(wt.preparedBy || '').toLowerCase()) {
    const err = new Error('Dual-Control SoD violation: walkthrough preparer cannot self-certify');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  const control = (state.controls || []).find((c) => c.id === wt.controlId);
  if (control && (control.controlType === 'AUTOMATED' || control.controlType === 'IT_DEPENDENT_MANUAL') && !wt.ipeVerified && wt.designConclusion === 'EFFECTIVE') {
    const err = new Error('Cannot certify effective design for IT-dependent/automated control without IPE verification');
    err.status = 409;
    err.code = 'IPE_NOT_VERIFIED';
    throw err;
  }

  wt.reviewedBy = reviewer;
  wt.reviewedAt = new Date().toISOString();
  wt.reviewNotes = String(input.notes || 'Independent design review completed per PCAOB AS 2201.34').trim();
  wt.status = 'CERTIFIED';
  wt.certificate = signCertificate(state, 'SXWT1', {
    walkthroughId: wt.id,
    controlId: wt.controlId,
    entityId: wt.entityId,
    period: wt.period,
    designConclusion: wt.designConclusion,
    ipeVerified: wt.ipeVerified,
    preparedBy: wt.preparedBy,
    reviewedBy: wt.reviewedBy,
  });

  appendAudit(state, {
    action: 'walkthrough.certified',
    actor,
    entityId: wt.entityId,
    targetId: wt.id,
    details: { controlId: wt.controlId, designConclusion: wt.designConclusion, kid: wt.certificate.kid },
  });
  return wt;
}

function recordTestRun(state, input, actor = 'system') {
  const control = (state.controls || []).find((c) => c.id === input.controlId);
  if (!control) {
    const err = new Error(`Control not found: ${input.controlId}`);
    err.status = 404;
    err.code = 'CONTROL_NOT_FOUND';
    throw err;
  }
  const period = String(input.period || control.period || '2026-FY').trim();
  const itgcCheck = areItgcDependenciesEffective(state, control, period);
  const sampling = computePcaobSampleSize({
    frequency: control.frequency,
    riskRating: control.riskRating,
    controlType: control.controlType,
    itgcEffective: itgcCheck.effective,
    populationSize: input.populationSize,
    rollForwardMonths: input.rollForwardMonths || 0,
  });

  const testedSampleCount = Math.trunc(Number(input.testedSampleCount || 0));
  const exceptionsCount = Math.trunc(Number(input.exceptionsCount || 0));
  const conclusion = String(input.conclusion || (exceptionsCount > 0 ? 'INEFFECTIVE' : 'EFFECTIVE')).toUpperCase();
  if (!['EFFECTIVE', 'INEFFECTIVE'].includes(conclusion)) {
    const err = new Error(`Invalid TOE conclusion: ${conclusion}`);
    err.status = 400;
    err.code = 'INVALID_TEST_CONCLUSION';
    throw err;
  }

  const ipeRequired = control.controlType === 'AUTOMATED' || control.controlType === 'IT_DEPENDENT_MANUAL';
  const ipeCompletenessChecked = Boolean(input.ipeCompletenessChecked);
  const ipeAccuracyChecked = Boolean(input.ipeAccuracyChecked);

  if (conclusion === 'EFFECTIVE') {
    if (testedSampleCount < sampling.totalRequiredSampleSize) {
      const err = new Error(
        `PCAOB sampling gate blocked: testedSampleCount (${testedSampleCount}) is below required sample size (${sampling.totalRequiredSampleSize})`
      );
      err.status = 409;
      err.code = 'INSUFFICIENT_SAMPLE_SIZE';
      err.details = { testedSampleCount, sampling };
      throw err;
    }
    if (ipeRequired && (!ipeCompletenessChecked || !ipeAccuracyChecked)) {
      const err = new Error('PCAOB IPE gate blocked: completeness and accuracy checks are mandatory for IT-dependent/automated controls');
      err.status = 409;
      err.code = 'IPE_NOT_VERIFIED';
      throw err;
    }
    if (exceptionsCount > 0) {
      const expandedRequired = sampling.totalRequiredSampleSize + sampling.expansionAddCount;
      const expandedCleared =
        sampling.expansionAllowed &&
        exceptionsCount === 1 &&
        Boolean(input.expandedSampleExecuted) &&
        testedSampleCount >= expandedRequired;
      if (!expandedCleared) {
        const err = new Error(
          `Test exceptions (${exceptionsCount}) prevent EFFECTIVE conclusion without valid expanded sample (${expandedRequired}) or deficiency logging`
        );
        err.status = 409;
        err.code = 'EXCEPTIONS_REQUIRE_DEFICIENCY';
        throw err;
      }
    }
  }

  const run = {
    id: input.id || `toe_${crypto.randomBytes(5).toString('hex')}`,
    controlId: control.id,
    entityId: control.entityId,
    period,
    phase: String(input.phase || 'YEAR_END').toUpperCase(), // INTERIM | ROLL_FORWARD | YEAR_END | RETEST
    sampling,
    itgcCheck,
    populationSize: input.populationSize !== undefined ? Math.trunc(Number(input.populationSize)) : null,
    testedSampleCount,
    exceptionsCount,
    expandedSampleExecuted: Boolean(input.expandedSampleExecuted),
    ipeRequired,
    ipeCompletenessChecked,
    ipeAccuracyChecked,
    evidenceArtifactIds: Array.isArray(input.evidenceArtifactIds) ? [...input.evidenceArtifactIds] : [],
    conclusion,
    notes: String(input.notes || '').trim(),
    status: 'PENDING_REVIEW',
    testedBy: actorLabel(actor),
    testedAt: new Date().toISOString(),
    reviewedBy: null,
    reviewedAt: null,
    certificate: null,
  };

  if (!Array.isArray(state.testRuns)) state.testRuns = [];
  state.testRuns.push(run);
  appendAudit(state, {
    action: 'test_run.recorded',
    actor,
    entityId: run.entityId,
    targetId: run.id,
    details: {
      controlId: run.controlId,
      period: run.period,
      phase: run.phase,
      testedSampleCount: run.testedSampleCount,
      requiredSampleSize: sampling.totalRequiredSampleSize,
      exceptionsCount: run.exceptionsCount,
      conclusion: run.conclusion,
    },
  });
  return run;
}

function reviewTestRun(state, testRunId, input, actor = 'system') {
  const run = (state.testRuns || []).find((t) => t.id === testRunId);
  if (!run) {
    const err = new Error(`Test run not found: ${testRunId}`);
    err.status = 404;
    err.code = 'TEST_RUN_NOT_FOUND';
    throw err;
  }
  if (run.status === 'CERTIFIED') {
    const err = new Error('Test run is already certified');
    err.status = 409;
    err.code = 'TEST_RUN_ALREADY_CERTIFIED';
    throw err;
  }
  const reviewer = actorLabel(actor);
  if (reviewer.toLowerCase() === String(run.testedBy || '').toLowerCase()) {
    const err = new Error('Dual-Control SoD violation: tester cannot self-review operating effectiveness test');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  run.reviewedBy = reviewer;
  run.reviewedAt = new Date().toISOString();
  run.reviewNotes = String(input.notes || 'Independent PCAOB AS 2201 workpaper review approved').trim();
  run.status = 'CERTIFIED';
  run.certificate = signCertificate(state, 'SXTE1', {
    testRunId: run.id,
    controlId: run.controlId,
    entityId: run.entityId,
    period: run.period,
    phase: run.phase,
    testedSampleCount: run.testedSampleCount,
    requiredSampleSize: run.sampling.totalRequiredSampleSize,
    exceptionsCount: run.exceptionsCount,
    itgcEscalated: run.sampling.itgcEscalated,
    conclusion: run.conclusion,
    testedBy: run.testedBy,
    reviewedBy: run.reviewedBy,
  });

  appendAudit(state, {
    action: 'test_run.certified',
    actor,
    entityId: run.entityId,
    targetId: run.id,
    details: { controlId: run.controlId, conclusion: run.conclusion, kid: run.certificate.kid },
  });
  return run;
}

module.exports = {
  SAMPLE_MATRIX,
  computePcaobSampleSize,
  areItgcDependenciesEffective,
  recordWalkthrough,
  reviewWalkthrough,
  recordTestRun,
  reviewTestRun,
};
