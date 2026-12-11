'use strict';

const {
  randomId,
  actorIdentity,
  actorLabel,
  signCertificate,
  appendAudit,
} = require('./security');
const { REGULATORY_AUTHORITIES } = require('./triage-engine');
const { computeMassBalance } = require('./traceability-engine');

const RADAR_COOLDOWN_MS = 24 * 60 * 60 * 1000;

function submitAgencyFiling(state, actor, input = {}) {
  if (!Array.isArray(state.filings)) state.filings = [];
  const recall = (state.recalls || []).find((r) => r.id === input.recallId);
  if (!recall) {
    const err = new Error('Recall not found');
    err.status = 404;
    err.code = 'RECALL_NOT_FOUND';
    throw err;
  }
  if (recall.status === 'DRAFT_HHE_PENDING_APPROVAL') {
    const err = new Error('Recall HHE must be approved and launched before submitting statutory agency filings');
    err.status = 409;
    err.code = 'RECALL_NOT_LAUNCHED';
    throw err;
  }

  const authorityCode = String(input.authority || recall.authority).trim().toUpperCase();
  const authority = REGULATORY_AUTHORITIES[authorityCode];
  if (!authority) {
    const err = new Error(`Unsupported regulatory authority: ${authorityCode}`);
    err.status = 400;
    err.code = 'INVALID_REGULATORY_AUTHORITY';
    throw err;
  }

  const filingType = String(input.filingType || 'INITIAL_NOTIFICATION').trim().toUpperCase();
  const clockHours = authority.clocksHours[recall.recallClass] || 72;
  const launchedMs = Date.parse(recall.launchedAt || recall.createdAt);
  const dueAtIso = new Date(launchedMs + clockHours * 3600 * 1000).toISOString();
  const submittedAtIso = input.submittedAt || new Date().toISOString();
  const isOverdue = Date.parse(submittedAtIso) > Date.parse(dueAtIso);

  const filing = {
    id: input.id || randomId('flg'),
    recallId: recall.id,
    recallCode: recall.recallCode,
    recallClass: recall.recallClass,
    region: authority.region,
    authority: authority.code,
    statute: authority.statute,
    filingType,
    agencyCaseRef: String(input.agencyCaseRef || `${authority.code}-${recall.recallCode}`).trim(),
    summary: String(input.summary || `${recall.recallClass} statutory notification for ${recall.sku}`).trim(),
    dueAt: dueAtIso,
    submittedAt: submittedAtIso,
    isOverdue,
    penaltyExposureCents: isOverdue ? authority.statutoryMaxPenaltyCents : '0',
    status: 'DRAFT_PENDING_CERTIFICATION',
    preparedBy: actorLabel(actor),
    preparedByIdentity: actorIdentity(actor),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
    createdAt: new Date().toISOString(),
  };

  state.filings.push(filing);
  appendAudit(state, {
    action: 'filing.prepared',
    actor,
    region: filing.region,
    targetId: filing.id,
    details: {
      recallId: recall.id,
      authority: filing.authority,
      filingType: filing.filingType,
      dueAt: filing.dueAt,
      isOverdue: filing.isOverdue,
    },
  });
  return filing;
}

function certifyAgencyFiling(state, actor, filingId, input = {}) {
  const filing = (state.filings || []).find((f) => f.id === filingId);
  if (!filing) {
    const err = new Error('Agency filing not found');
    err.status = 404;
    err.code = 'FILING_NOT_FOUND';
    throw err;
  }
  if (filing.status === 'SUBMITTED_CERTIFIED') {
    const err = new Error('Agency filing is already certified and locked');
    err.status = 423;
    err.code = 'FILING_LOCKED';
    throw err;
  }
  if (actorIdentity(actor) === filing.preparedByIdentity) {
    const err = new Error('Dual-Control SoD violation: filing preparer cannot self-certify regulatory submission');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const cert = signCertificate(state, 'RFDA1', {
    filingId: filing.id,
    recallId: filing.recallId,
    recallCode: filing.recallCode,
    recallClass: filing.recallClass,
    authority: filing.authority,
    statute: filing.statute,
    filingType: filing.filingType,
    agencyCaseRef: filing.agencyCaseRef,
    dueAt: filing.dueAt,
    submittedAt: filing.submittedAt,
    isOverdue: filing.isOverdue,
    preparedBy: filing.preparedBy,
    certifiedBy: actorLabel(actor),
    notes: String(input.notes || 'Independent regulatory counsel certification'),
  });

  filing.status = 'SUBMITTED_CERTIFIED';
  filing.certifiedBy = actorLabel(actor);
  filing.certifiedAt = cert.issuedAt;
  filing.certificate = cert;

  appendAudit(state, {
    action: 'filing.certified',
    actor,
    region: filing.region,
    targetId: filing.id,
    details: { authority: filing.authority, agencyCaseRef: filing.agencyCaseRef, kid: cert.kid },
  });
  return filing;
}

function requestWaiver(state, actor, input = {}) {
  if (!Array.isArray(state.waivers)) state.waivers = [];
  const recall = (state.recalls || []).find((r) => r.id === input.recallId);
  if (!recall) {
    const err = new Error('Recall not found');
    err.status = 404;
    err.code = 'RECALL_NOT_FOUND';
    throw err;
  }
  if (recall.recallClass === 'CLASS_I') {
    const err = new Error(
      'Statutory prohibition: effectiveness-check and mass-balance waivers are strictly forbidden on CLASS_I life-threatening recalls'
    );
    err.status = 409;
    err.code = 'CLASS_I_WAIVER_FORBIDDEN';
    throw err;
  }

  const waiverType = String(input.waiverType || 'EFFECTIVENESS_THRESHOLD').trim().toUpperCase();
  const justification = String(input.justification || '').trim();
  if (!justification) {
    const err = new Error('Waiver justification is required');
    err.status = 400;
    err.code = 'JUSTIFICATION_REQUIRED';
    throw err;
  }

  const expiresAt = input.expiresAt || new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString();
  const waiver = {
    id: input.id || randomId('wav'),
    recallId: recall.id,
    recallCode: recall.recallCode,
    recallClass: recall.recallClass,
    region: recall.region,
    waiverType,
    justification,
    expiresAt,
    status: 'PENDING_APPROVAL',
    requestedBy: actorLabel(actor),
    requestedByIdentity: actorIdentity(actor),
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    certificate: null,
    revokedAt: null,
    revokedBy: null,
  };

  state.waivers.push(waiver);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    region: recall.region,
    targetId: waiver.id,
    details: { recallId: recall.id, waiverType, expiresAt },
  });
  return waiver;
}

function approveWaiver(state, actor, waiverId) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'PENDING_APPROVAL') {
    const err = new Error(`Waiver cannot be approved in status ${waiver.status}`);
    err.status = 409;
    err.code = 'INVALID_WAIVER_STATE';
    throw err;
  }
  if (actorIdentity(actor) === waiver.requestedByIdentity) {
    const err = new Error('Dual-Control SoD violation: requester cannot self-approve recall waiver');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const cert = signCertificate(state, 'RFWA1', {
    waiverId: waiver.id,
    recallId: waiver.recallId,
    recallCode: waiver.recallCode,
    recallClass: waiver.recallClass,
    waiverType: waiver.waiverType,
    expiresAt: waiver.expiresAt,
    requestedBy: waiver.requestedBy,
    approvedBy: actorLabel(actor),
  });

  waiver.status = 'APPROVED';
  waiver.approvedBy = actorLabel(actor);
  waiver.approvedAt = cert.issuedAt;
  waiver.certificate = cert;

  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    region: waiver.region,
    targetId: waiver.id,
    details: { recallId: waiver.recallId, waiverType: waiver.waiverType, kid: cert.kid },
  });
  return waiver;
}

function revokeWaiver(state, actor, waiverId, reason) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  waiver.status = 'REVOKED';
  waiver.revokedAt = new Date().toISOString();
  waiver.revokedBy = actorLabel(actor);
  waiver.revokeReason = String(reason || 'Revoked by QA/Regulatory authority');
  appendAudit(state, {
    action: 'waiver.revoked',
    actor,
    region: waiver.region,
    targetId: waiver.id,
    details: { reason: waiver.revokeReason },
  });
  return waiver;
}

function hasActiveWaiver(state, recallId, waiverType) {
  const now = Date.now();
  return (state.waivers || []).some(
    (w) =>
      w.recallId === recallId &&
      w.status === 'APPROVED' &&
      (w.waiverType === waiverType || w.waiverType === 'FULL_CLOSURE_VARIANCE') &&
      Date.parse(w.expiresAt) > now
  );
}

function closeAndTerminateRecall(state, actor, recallId, input = {}) {
  if (state.governance?.globalFreeze) {
    const err = new Error('Global Regulatory Hold is active — recall termination blocked');
    err.status = 423;
    err.code = 'GLOBAL_HOLD_ACTIVE';
    throw err;
  }

  const recall = (state.recalls || []).find((r) => r.id === recallId);
  if (!recall) {
    const err = new Error('Recall not found');
    err.status = 404;
    err.code = 'RECALL_NOT_FOUND';
    throw err;
  }
  if (recall.status === 'TERMINATED_CLOSED') {
    const err = new Error('Recall is already closed and locked');
    err.status = 423;
    err.code = 'RECALL_CLOSED';
    throw err;
  }
  if (recall.status !== 'ACTIVE_RECALL') {
    const err = new Error('Only an ACTIVE_RECALL can be terminated');
    err.status = 409;
    err.code = 'RECALL_NOT_ACTIVE';
    throw err;
  }

  const closerId = actorIdentity(actor);
  if (closerId === recall.createdByIdentity) {
    const err = new Error('Dual-Control SoD violation: recall author cannot self-certify recall termination');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const certifiedFilings = (state.filings || []).filter(
    (f) => f.recallId === recall.id && f.status === 'SUBMITTED_CERTIFIED'
  );
  if (certifiedFilings.length === 0) {
    const err = new Error('Cannot terminate recall without at least one certified statutory agency filing (RFDA1)');
    err.status = 409;
    err.code = 'AGENCY_FILING_PENDING';
    throw err;
  }

  const mb = computeMassBalance(state, recall.id);
  const effWaived = recall.recallClass !== 'CLASS_I' && hasActiveWaiver(state, recall.id, 'EFFECTIVENESS_THRESHOLD');
  const mbWaived = recall.recallClass !== 'CLASS_I' && hasActiveWaiver(state, recall.id, 'MASS_BALANCE_VARIANCE');

  if (!mb.meetsEffectivenessThreshold && !effWaived) {
    const err = new Error(
      `Effectiveness check threshold unmet: ${mb.effectivenessResponseBps} bps < required ${mb.minEffectivenessBps} bps (${recall.effectivenessLevel})`
    );
    err.status = 409;
    err.code = 'EFFECTIVENESS_THRESHOLD_UNMET';
    err.details = mb;
    throw err;
  }

  if (!mb.meetsMassBalanceThreshold && !mbWaived) {
    const err = new Error(
      `Lot mass-balance reconciliation unmet: ${mb.massBalanceBps} bps < required ${mb.minMassBalanceBps} bps (${recall.recallClass})`
    );
    err.status = 409;
    err.code = 'MASS_BALANCE_UNRECONCILED';
    err.details = mb;
    throw err;
  }

  const cert = signCertificate(state, 'RFCL1', {
    recallId: recall.id,
    recallCode: recall.recallCode,
    sku: recall.sku,
    region: recall.region,
    authority: recall.authority,
    recallClass: recall.recallClass,
    effectivenessLevel: recall.effectivenessLevel,
    effectivenessResponseBps: mb.effectivenessResponseBps,
    massBalanceBps: mb.massBalanceBps,
    totalManufacturedUnits: mb.totalManufacturedUnits,
    accountedTotalUnits: mb.accountedTotalUnits,
    unaccountedUnits: mb.unaccountedUnits,
    certifiedFilingCount: certifiedFilings.length,
    closedBy: actorLabel(actor),
    agencyTerminationRef: String(input.agencyTerminationRef || `TERM-${recall.recallCode}`).trim(),
  });

  recall.status = 'TERMINATED_CLOSED';
  recall.closedAt = cert.issuedAt;
  recall.closedBy = actorLabel(actor);
  recall.agencyTerminationRef = cert.payload.agencyTerminationRef;
  recall.closureCertificate = cert;

  appendAudit(state, {
    action: 'recall.terminated_closed',
    actor,
    region: recall.region,
    targetId: recall.id,
    details: {
      recallCode: recall.recallCode,
      effectivenessResponseBps: mb.effectivenessResponseBps,
      massBalanceBps: mb.massBalanceBps,
      kid: cert.kid,
    },
  });
  return { recall, massBalance: mb, certificate: cert };
}

function setGlobalFreeze(state, actor, enabled, reason) {
  if (!state.governance) state.governance = {};
  state.governance.globalFreeze = Boolean(enabled);
  state.governance.freezeReason = enabled ? String(reason || 'FDA/CPSC Regulatory Inspection Hold') : null;
  state.governance.freezeUpdatedAt = new Date().toISOString();
  state.governance.freezeUpdatedBy = actorLabel(actor);
  appendAudit(state, {
    action: enabled ? 'governance.global_freeze_enabled' : 'governance.global_freeze_released',
    actor,
    targetId: 'global_governance',
    details: { globalFreeze: state.governance.globalFreeze, reason: state.governance.freezeReason },
  });
  return state.governance;
}

function evaluateRecallGate(state, query = {}) {
  const skuFilter = query.sku ? String(query.sku).trim().toUpperCase() : null;
  const lotFilter = query.lotNumber ? String(query.lotNumber).trim().toUpperCase() : null;
  const regionFilter = query.region ? String(query.region).trim().toUpperCase() : null;

  const blockers = [];
  if (state.governance?.globalFreeze) {
    blockers.push({
      code: 'GLOBAL_HOLD_ACTIVE',
      message: state.governance.freezeReason || 'Global Regulatory Stop-Ship Hold is active',
    });
  }

  const activeRecalls = (state.recalls || []).filter((r) => {
    if (r.status === 'TERMINATED_CLOSED') return false;
    if (regionFilter && r.region !== regionFilter) return false;
    if (skuFilter && r.sku !== skuFilter) return false;
    return true;
  });

  if (lotFilter) {
    const matchingLots = (state.lots || []).filter((l) => l.lotNumber === lotFilter);
    for (const lot of matchingLots) {
      const parent = (state.recalls || []).find((r) => r.id === lot.recallId);
      if (parent && parent.status !== 'TERMINATED_CLOSED') {
        blockers.push({
          code: 'LOT_UNDER_ACTIVE_RECALL',
          recallId: parent.id,
          recallCode: parent.recallCode,
          recallClass: parent.recallClass,
          sku: parent.sku,
          lotNumber: lot.lotNumber,
          message: `Lot ${lot.lotNumber} (SKU ${parent.sku}) is subject to active ${parent.recallClass} recall ${parent.recallCode}`,
        });
      }
    }
  } else if (skuFilter) {
    for (const r of activeRecalls) {
      blockers.push({
        code: 'SKU_UNDER_ACTIVE_RECALL',
        recallId: r.id,
        recallCode: r.recallCode,
        recallClass: r.recallClass,
        sku: r.sku,
        message: `SKU ${r.sku} has active unclosed ${r.recallClass} recall ${r.recallCode}`,
      });
    }
  } else {
    // Portfolio-level gate: block if any active Class I recall has an overdue uncertified agency clock or open Class I recall
    const now = Date.now();
    for (const r of activeRecalls) {
      if (r.recallClass === 'CLASS_I') {
        const hasCertFiling = (state.filings || []).some(
          (f) => f.recallId === r.id && f.status === 'SUBMITTED_CERTIFIED'
        );
        const deadlineMs = r.statutoryDeadlineAt ? Date.parse(r.statutoryDeadlineAt) : null;
        const overdue = !hasCertFiling && deadlineMs !== null && now > deadlineMs;
        if (overdue) {
          blockers.push({
            code: 'CLASS_I_FILING_OVERDUE',
            recallId: r.id,
            recallCode: r.recallCode,
            message: `CLASS_I recall ${r.recallCode} exceeded 24h statutory reporting deadline without certified RFDA1 filing`,
          });
        }
        const mb = computeMassBalance(state, r.id);
        if (!mb.meetsEffectivenessThreshold) {
          blockers.push({
            code: 'CLASS_I_EFFECTIVENESS_INCOMPLETE',
            recallId: r.id,
            recallCode: r.recallCode,
            effectivenessResponseBps: mb.effectivenessResponseBps,
            message: `CLASS_I recall ${r.recallCode} Level A effectiveness check incomplete (${mb.effectivenessResponseBps} bps / 10000 bps)`,
          });
        }
      }
    }
  }

  return {
    gateStatus: blockers.length === 0 ? 'PASS' : 'BLOCKED',
    sku: skuFilter,
    lotNumber: lotFilter,
    region: regionFilter,
    globalFreeze: Boolean(state.governance?.globalFreeze),
    activeRecallCount: activeRecalls.length,
    blockerCount: blockers.length,
    blockers,
    evaluatedAt: new Date().toISOString(),
  };
}

function runPostureRadar(state, actor, options = {}) {
  if (!state.governance) state.governance = {};
  const now = Date.now();
  const lastRunAt = state.governance.lastRadarRunAt ? Date.parse(state.governance.lastRadarRunAt) : 0;
  const force = Boolean(options.force);

  if (lastRunAt && now - lastRunAt < RADAR_COOLDOWN_MS) {
    const canBypass = force && (actor?.role === 'ADMIN' || actor?.role === 'QA_DIRECTOR');
    if (!canBypass) {
      const retryAfterSeconds = Math.ceil((RADAR_COOLDOWN_MS - (now - lastRunAt)) / 1000);
      const err = new Error(`Posture radar cooldown active (24h window); retry in ${retryAfterSeconds}s`);
      err.status = 429;
      err.code = 'RADAR_COOLDOWN_ACTIVE';
      err.retryAfterSeconds = retryAfterSeconds;
      throw err;
    }
  }

  const recalls = state.recalls || [];
  const activeRecalls = recalls.filter((r) => r.status !== 'TERMINATED_CLOSED');
  const activeClass1 = activeRecalls.filter((r) => r.recallClass === 'CLASS_I');
  const nonResponsiveShipments = (state.shipments || []).filter(
    (s) => s.responseStatus === 'NON_RESPONSIVE_ESCALATED'
  );
  const overdueFilings = (state.filings || []).filter((f) => f.isOverdue && f.status !== 'SUBMITTED_CERTIFIED');

  let totalExposureCents = 0n;
  for (const r of activeRecalls) {
    const mb = computeMassBalance(state, r.id);
    totalExposureCents += BigInt(mb.estimatedProductLiabilityCents);
  }

  const mockRecallAt = state.governance.lastMockRecallAt ? Date.parse(state.governance.lastMockRecallAt) : 0;
  const mockRecallStale = !mockRecallAt || now - mockRecallAt > 365 * 24 * 3600 * 1000;

  let postureScore = 100;
  if (activeClass1.length > 0) postureScore -= 25;
  if (overdueFilings.length > 0) postureScore -= 30;
  if (nonResponsiveShipments.length > 0) postureScore -= Math.min(20, nonResponsiveShipments.length * 10);
  if (mockRecallStale) postureScore -= 15;
  if (state.governance.globalFreeze) postureScore -= 10;
  postureScore = Math.max(0, postureScore);

  const summary = {
    postureScore,
    grade: postureScore >= 90 ? 'A' : postureScore >= 75 ? 'B' : postureScore >= 60 ? 'C' : 'D',
    totalRecalls: recalls.length,
    activeRecalls: activeRecalls.length,
    activeClass1Count: activeClass1.length,
    nonResponsiveDistributorCount: nonResponsiveShipments.length,
    overdueUncertifiedFilings: overdueFilings.length,
    mockRecallStale,
    activeProductLiabilityCents: totalExposureCents.toString(),
    globalFreeze: Boolean(state.governance.globalFreeze),
  };

  const cert = signCertificate(state, 'RFPS1', {
    ...summary,
    sweptBy: actorLabel(actor),
    forced: force,
  });

  state.governance.lastRadarRunAt = cert.issuedAt;
  state.governance.lastRadarCertificate = cert;
  state.governance.lastRadarSummary = summary;

  appendAudit(state, {
    action: 'radar.posture_swept',
    actor,
    targetId: cert.kid,
    details: { postureScore: summary.postureScore, grade: summary.grade, forced: force },
  });

  return { summary, certificate: cert };
}

function computeOverview(state) {
  const recalls = state.recalls || [];
  const activeRecalls = recalls.filter((r) => r.status !== 'TERMINATED_CLOSED');
  const closedRecalls = recalls.filter((r) => r.status === 'TERMINATED_CLOSED');
  const shipments = state.shipments || [];
  const filings = state.filings || [];

  let totalManufactured = 0n;
  let totalAccounted = 0n;
  let activeLiabilityCents = 0n;

  const recallSummaries = recalls.map((r) => {
    const mb = computeMassBalance(state, r.id);
    totalManufactured += BigInt(mb.totalManufacturedUnits);
    totalAccounted += BigInt(mb.accountedTotalUnits);
    if (r.status !== 'TERMINATED_CLOSED') {
      activeLiabilityCents += BigInt(mb.estimatedProductLiabilityCents);
    }
    return {
      id: r.id,
      recallCode: r.recallCode,
      sku: r.sku,
      productName: r.productName,
      region: r.region,
      authority: r.authority,
      recallClass: r.recallClass,
      effectivenessLevel: r.effectivenessLevel,
      status: r.status,
      massBalanceBps: mb.massBalanceBps,
      effectivenessResponseBps: mb.effectivenessResponseBps,
      unaccountedUnits: mb.unaccountedUnits,
      estimatedProductLiabilityCents: mb.estimatedProductLiabilityCents,
    };
  });

  const regions = {};
  for (const r of recallSummaries) {
    if (!regions[r.region]) {
      regions[r.region] = { region: r.region, total: 0, active: 0, class1: 0, closed: 0 };
    }
    regions[r.region].total += 1;
    if (r.status === 'TERMINATED_CLOSED') regions[r.region].closed += 1;
    else regions[r.region].active += 1;
    if (r.recallClass === 'CLASS_I' && r.status !== 'TERMINATED_CLOSED') regions[r.region].class1 += 1;
  }

  return {
    totalRecalls: recalls.length,
    activeRecalls: activeRecalls.length,
    closedRecalls: closedRecalls.length,
    activeClass1Count: activeRecalls.filter((r) => r.recallClass === 'CLASS_I').length,
    totalShipments: shipments.length,
    respondedShipments: shipments.filter((s) => s.responseStatus === 'RESPONDED_VERIFIED').length,
    nonResponsiveShipments: shipments.filter((s) => s.responseStatus === 'NON_RESPONSIVE_ESCALATED').length,
    certifiedFilings: filings.filter((f) => f.status === 'SUBMITTED_CERTIFIED').length,
    pendingFilings: filings.filter((f) => f.status !== 'SUBMITTED_CERTIFIED').length,
    totalManufacturedUnits: totalManufactured.toString(),
    totalAccountedUnits: totalAccounted.toString(),
    activeProductLiabilityCents: activeLiabilityCents.toString(),
    globalFreeze: Boolean(state.governance?.globalFreeze),
    lastMockRecallAt: state.governance?.lastMockRecallAt || null,
    lastRadarSummary: state.governance?.lastRadarSummary || null,
    regionMatrix: Object.values(regions),
    recallSummaries,
  };
}

module.exports = {
  RADAR_COOLDOWN_MS,
  submitAgencyFiling,
  certifyAgencyFiling,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  closeAndTerminateRecall,
  setGlobalFreeze,
  evaluateRecallGate,
  runPostureRadar,
  computeOverview,
};
