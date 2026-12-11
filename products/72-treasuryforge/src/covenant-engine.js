'use strict';

const crypto = require('node:crypto');
const { summarizeCashPosition } = require('./cash-ledger-engine');
const { analyzeConcentration } = require('./concentration-engine');
const { build13WeekForecast } = require('./forecast-engine');
const { signCertificate, appendAudit, sha256Hex, actorLabel } = require('./security');

const VALID_COVENANT_METRICS = new Set([
  'MIN_UNRESTRICTED_CASH',
  'MIN_RUNWAY_MONTHS',
  'MAX_SINGLE_BANK_SHARE_BPS',
  'MIN_INSURED_RATIO_BPS',
  'MAX_MONTHLY_NET_BURN',
  'MIN_LIQUIDITY_TO_DEBT_BPS',
]);

function createCovenant(state, input, actor = 'system') {
  const entityId = String(input.entityId || '').trim();
  const entity = (state.entities || []).find((e) => e.id === entityId);
  if (!entity) {
    const err = new Error(`Entity not found: ${entityId}`);
    err.status = 404;
    err.code = 'ENTITY_NOT_FOUND';
    throw err;
  }
  const metric = String(input.metric || '').toUpperCase();
  if (!VALID_COVENANT_METRICS.has(metric)) {
    const err = new Error(`Invalid covenant metric: ${metric}`);
    err.status = 400;
    err.code = 'INVALID_COVENANT_METRIC';
    throw err;
  }
  const thresholdValue = Number(input.thresholdValue);
  if (!Number.isFinite(thresholdValue) || thresholdValue < 0) {
    const err = new Error('thresholdValue must be a non-negative number');
    err.status = 400;
    err.code = 'INVALID_THRESHOLD_VALUE';
    throw err;
  }

  const cov = {
    id: input.id || `cov_${crypto.randomBytes(4).toString('hex')}`,
    entityId,
    facilityId: String(input.facilityId || 'fac_default'),
    lenderName: String(input.lenderName || 'Senior Venture Lender').trim(),
    name: String(input.name || metric).trim(),
    metric,
    thresholdValue,
    debtPrincipalCents: Number(input.debtPrincipalCents || 0),
    hardGate: input.hardGate !== false,
    active: true,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  if (!Array.isArray(state.covenants)) state.covenants = [];
  state.covenants.push(cov);

  appendAudit(state, {
    action: 'covenant.created',
    actor,
    entityId,
    targetId: cov.id,
    details: { metric: cov.metric, thresholdValue: cov.thresholdValue, lenderName: cov.lenderName },
  });

  return cov;
}

function evaluateCovenants(state, entityId = null, options = {}) {
  const proposedDisbursementCents = Number(options.proposedDisbursementCents || 0);
  const cash = summarizeCashPosition(state, entityId);
  const conc = analyzeConcentration(state, entityId);
  const forecast = build13WeekForecast(state, { entityId, scenario: 'BASE' });

  const effectiveUnrestrictedCents = Math.max(0, cash.unrestrictedUsdCents - proposedDisbursementCents);
  const effectiveRunwayMonths =
    forecast.avgWeeklyNetBurnCents > 0
      ? Number(((Math.floor(effectiveUnrestrictedCents / forecast.avgWeeklyNetBurnCents) * 12) / 52).toFixed(1))
      : 999;

  const covenants = (state.covenants || []).filter((c) => c.active && (!entityId || c.entityId === entityId));

  const results = covenants.map((cov) => {
    let actualValue = 0;
    let passed = false;
    let headroom = 0;
    let watchBand = false;
    let unit = 'CENTS';

    if (cov.metric === 'MIN_UNRESTRICTED_CASH') {
      actualValue = effectiveUnrestrictedCents;
      headroom = actualValue - cov.thresholdValue;
      passed = actualValue >= cov.thresholdValue;
      watchBand = passed && headroom < Math.round(cov.thresholdValue * 0.1);
      unit = 'USD_CENTS';
    } else if (cov.metric === 'MIN_RUNWAY_MONTHS') {
      actualValue = effectiveRunwayMonths;
      headroom = Number((actualValue - cov.thresholdValue).toFixed(1));
      passed = actualValue >= cov.thresholdValue;
      watchBand = passed && headroom < 2.0;
      unit = 'MONTHS';
    } else if (cov.metric === 'MAX_SINGLE_BANK_SHARE_BPS') {
      actualValue = conc.maxBankShareBps;
      headroom = cov.thresholdValue - actualValue;
      passed = actualValue <= cov.thresholdValue;
      watchBand = passed && headroom < 300;
      unit = 'BPS';
    } else if (cov.metric === 'MIN_INSURED_RATIO_BPS') {
      actualValue = conc.insuredRatioBps;
      headroom = actualValue - cov.thresholdValue;
      passed = actualValue >= cov.thresholdValue;
      watchBand = passed && headroom < 500;
      unit = 'BPS';
    } else if (cov.metric === 'MAX_MONTHLY_NET_BURN') {
      actualValue = forecast.avgMonthlyNetBurnCents;
      headroom = cov.thresholdValue - actualValue;
      passed = actualValue <= cov.thresholdValue;
      watchBand = passed && headroom < Math.round(cov.thresholdValue * 0.1);
      unit = 'USD_CENTS';
    } else if (cov.metric === 'MIN_LIQUIDITY_TO_DEBT_BPS') {
      const debt = cov.debtPrincipalCents > 0 ? cov.debtPrincipalCents : 1;
      actualValue = Math.round((effectiveUnrestrictedCents * 10_000) / debt);
      headroom = actualValue - cov.thresholdValue;
      passed = actualValue >= cov.thresholdValue;
      watchBand = passed && headroom < 1500;
      unit = 'BPS';
    }

    const activeWaiver = (state.waivers || []).find(
      (w) =>
        w.status === 'APPROVED' &&
        w.entityId === cov.entityId &&
        w.category === 'COVENANT_GRACE' &&
        (!w.targetCovenantId || w.targetCovenantId === cov.id) &&
        new Date(w.expiresAt).getTime() > Date.now()
    );

    let status = 'PASS';
    if (!passed) {
      status = activeWaiver ? 'WAIVED' : 'BREACH';
    } else if (watchBand) {
      status = 'WATCH';
    }

    return {
      id: cov.id,
      entityId: cov.entityId,
      facilityId: cov.facilityId,
      lenderName: cov.lenderName,
      name: cov.name,
      metric: cov.metric,
      unit,
      thresholdValue: cov.thresholdValue,
      actualValue,
      headroom,
      hardGate: cov.hardGate,
      waiverId: activeWaiver ? activeWaiver.id : null,
      status,
    };
  });

  const breachCount = results.filter((r) => r.status === 'BREACH').length;
  const hardBreachCount = results.filter((r) => r.status === 'BREACH' && r.hardGate).length;
  const watchCount = results.filter((r) => r.status === 'WATCH').length;
  const waivedCount = results.filter((r) => r.status === 'WAIVED').length;

  return {
    entityId: entityId || 'ALL',
    asOf: new Date().toISOString(),
    proposedDisbursementCents,
    effectiveUnrestrictedCents,
    overallStatus: breachCount > 0 ? 'BREACH' : watchCount > 0 ? 'WATCH' : 'COMPLIANT',
    breachCount,
    hardBreachCount,
    watchCount,
    waivedCount,
    passCount: results.filter((r) => r.status === 'PASS').length,
    covenants: results,
  };
}

/**
 * Dual-control Covenant Compliance Package Submission & Ed25519 TFCV1 Certification.
 */
function submitCovenantCertification(state, input, actor = 'system') {
  const entityId = String(input.entityId || '').trim();
  const periodYm = String(input.periodYm || '').trim();
  if (!entityId || !/^\d{4}-\d{2}$/.test(periodYm)) {
    const err = new Error('Valid entityId and periodYm (YYYY-MM) are required');
    err.status = 400;
    err.code = 'INVALID_CERT_PERIOD';
    throw err;
  }

  const evaluation = evaluateCovenants(state, entityId);
  const cash = summarizeCashPosition(state, entityId);
  const conc = analyzeConcentration(state, entityId);

  const certRec = {
    id: `ccert_${crypto.randomBytes(5).toString('hex')}`,
    entityId,
    periodYm,
    facilityId: String(input.facilityId || 'fac_svb_vd_01'),
    notes: String(input.notes || '').trim(),
    status: 'PENDING_CERTIFICATION',
    overallStatus: evaluation.overallStatus,
    unrestrictedUsdCents: cash.unrestrictedUsdCents,
    totalUsdCents: cash.totalUsdCents,
    insuredRatioBps: conc.insuredRatioBps,
    snapshotDigest: sha256Hex({ evaluation, totalUsdCents: cash.totalUsdCents, insuredRatioBps: conc.insuredRatioBps }),
    covenants: evaluation.covenants,
    submittedBy: actorLabel(actor),
    submittedById: typeof actor === 'object' && actor.id ? actor.id : actorLabel(actor),
    submittedAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
  };

  if (!Array.isArray(state.covenantCertifications)) state.covenantCertifications = [];
  state.covenantCertifications.push(certRec);

  appendAudit(state, {
    action: 'covenant_cert.submitted',
    actor,
    entityId,
    targetId: certRec.id,
    details: { periodYm, overallStatus: certRec.overallStatus, breachCount: evaluation.breachCount },
  });

  return certRec;
}

function certifyCovenantCertification(state, certId, actor = 'system') {
  const rec = (state.covenantCertifications || []).find((c) => c.id === certId);
  if (!rec) {
    const err = new Error(`Covenant certification not found: ${certId}`);
    err.status = 404;
    err.code = 'COVENANT_CERT_NOT_FOUND';
    throw err;
  }
  if (rec.status !== 'PENDING_CERTIFICATION') {
    const err = new Error(`Covenant certification already ${rec.status}`);
    err.status = 409;
    err.code = 'COVENANT_CERT_NOT_PENDING';
    throw err;
  }
  const certifierId = typeof actor === 'object' && actor.id ? actor.id : actorLabel(actor);
  const certifierName = actorLabel(actor);
  if (certifierId === rec.submittedById || certifierName === rec.submittedBy) {
    const err = new Error('Dual-control SoD violation: submitter cannot certify own lender compliance package');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const cert = signCertificate(state, 'TFCV1', {
    certificationId: rec.id,
    entityId: rec.entityId,
    periodYm: rec.periodYm,
    facilityId: rec.facilityId,
    overallStatus: rec.overallStatus,
    unrestrictedUsdCents: rec.unrestrictedUsdCents,
    totalUsdCents: rec.totalUsdCents,
    insuredRatioBps: rec.insuredRatioBps,
    snapshotDigest: rec.snapshotDigest,
    submittedBy: rec.submittedBy,
    certifiedBy: certifierName,
  });

  rec.status = 'CERTIFIED';
  rec.certifiedBy = certifierName;
  rec.certifiedAt = new Date().toISOString();
  rec.certificate = cert;

  appendAudit(state, {
    action: 'covenant_cert.certified',
    actor,
    entityId: rec.entityId,
    targetId: rec.id,
    details: { periodYm: rec.periodYm, overallStatus: rec.overallStatus, kid: cert.kid },
  });

  return rec;
}

/**
 * Programmable Payment / Treasury Compliance Gate.
 * Returns { allowed: true | false } — blocks (451 / CLI exit 2) if hard covenants are in unwaived BREACH
 * or if the proposed disbursement breaches the liquidity covenant floor.
 */
function evaluateTreasuryGate(state, input = {}) {
  const entityId = String(input.entityId || 'ent_us_hq');
  const proposedDisbursementCents = Number(input.proposedDisbursementCents || 0);
  if (!Number.isSafeInteger(proposedDisbursementCents) || proposedDisbursementCents < 0) {
    const err = new Error('proposedDisbursementCents must be a non-negative integer');
    err.status = 400;
    err.code = 'INVALID_AMOUNT_CENTS';
    throw err;
  }

  const evaluation = evaluateCovenants(state, entityId, { proposedDisbursementCents });
  const conc = analyzeConcentration(state, entityId);
  const blockingReasons = [];

  for (const cov of evaluation.covenants) {
    if (cov.status === 'BREACH' && cov.hardGate) {
      blockingReasons.push({
        code: `COVENANT_BREACH_${cov.metric}`,
        covenantId: cov.id,
        name: cov.name,
        thresholdValue: cov.thresholdValue,
        actualValue: cov.actualValue,
      });
    }
  }

  if (input.requireConcentrationCompliance && conc.breachCount > 0) {
    blockingReasons.push({
      code: 'FDIC_CONCENTRATION_BREACH',
      breachCount: conc.breachCount,
      totalUninsuredUsdCents: conc.totalUninsuredUsdCents,
    });
  }

  const allowed = blockingReasons.length === 0;
  return {
    entityId,
    proposedDisbursementCents,
    allowed,
    decision: allowed ? 'ALLOW' : 'BLOCK',
    overallCovenantStatus: evaluation.overallStatus,
    effectiveUnrestrictedCents: evaluation.effectiveUnrestrictedCents,
    blockingReasons,
    evaluatedAt: new Date().toISOString(),
  };
}

module.exports = {
  VALID_COVENANT_METRICS,
  createCovenant,
  evaluateCovenants,
  submitCovenantCertification,
  certifyCovenantCertification,
  evaluateTreasuryGate,
};
