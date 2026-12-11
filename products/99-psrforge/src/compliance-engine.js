'use strict';

const {
  generateId,
  issueCertificate,
  hashPin,
  verifyPin,
  issuePortalToken,
  canAccessMemberState,
  appendAudit,
  ensureSigningKeys,
} = require('./security');
const {
  PSP_TYPES,
  NON_WAIVABLE_PROHIBITIONS,
  ALLOWED_WAIVER_TYPES,
  validateLei,
  validateBic,
  validateIban,
  evaluateFeeParity,
  evaluateVopMatch,
  evaluateInstantTransfer,
  evaluateDailySanctionsSweep,
  evaluateAppFraudClaim,
  toBigIntCents,
} = require('./psr-engine');

const RADAR_COOLDOWN_MS = 24 * 60 * 60 * 1000;
const ALLOWED_PORTAL_ROLES = new Set(['NCA_EBA_SUPERVISOR', 'CORRESPONDENT_PSP', 'EXTERNAL_AUDITOR']);

function httpError(status, code, message) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  return err;
}

function assertMemberStateAccess(actor, memberState) {
  if (!canAccessMemberState(actor, memberState)) {
    throw httpError(
      403,
      'MEMBER_STATE_SCOPE_FORBIDDEN',
      `Actor scoped to ${actor.memberStateScope} cannot access member state ${memberState}`
    );
  }
}

function assertNotFrozen(state, actionLabel) {
  if (state.governance && state.governance.supervisoryFreeze) {
    throw httpError(
      423,
      'EBA_SUPERVISORY_FREEZE_ACTIVE',
      `Cannot ${actionLabel}: EBA/NCA supervisory freeze is active (${state.governance.freezeReason || 'Supervisory Order'})`
    );
  }
}

function getPspOrThrow(state, pspId) {
  const psp = (state.psps || []).find((p) => p.id === pspId);
  if (!psp) throw httpError(404, 'PSP_NOT_FOUND', `PSP ${pspId} not found`);
  return psp;
}

function registerPsp(state, input, actor) {
  assertNotFrozen(state, 'register PSP');
  const legalName = String(input.legalName || '').trim();
  const memberState = String(input.memberState || 'DE').trim().toUpperCase();
  const ncaAuthority = String(input.ncaAuthority || 'BaFin / Bundesbank').trim();
  const pspType = String(input.pspType || 'CREDIT_INSTITUTION').trim().toUpperCase();
  const leiCheck = validateLei(input.lei);
  const bicCheck = validateBic(input.bic);

  if (!legalName) throw httpError(400, 'LEGAL_NAME_REQUIRED', 'PSP legalName is required');
  if (!leiCheck.valid) throw httpError(400, leiCheck.error, `Invalid ISO 17442 LEI: ${leiCheck.error}`);
  if (!bicCheck.valid) throw httpError(400, bicCheck.error, `Invalid ISO 9362 BIC: ${bicCheck.error}`);
  if (!PSP_TYPES[pspType]) throw httpError(400, 'INVALID_PSP_TYPE', `Unsupported PSP type "${pspType}"`);
  assertMemberStateAccess(actor, memberState);

  const channelSchedules = Array.isArray(input.channelSchedules) && input.channelSchedules.length > 0
    ? input.channelSchedules
    : [
        { channel: 'ONLINE_BANKING', sctStandardFeeEurCents: '0', sctInstFeeEurCents: '0', monthlyTxCount: '10000' },
        { channel: 'MOBILE_APP', sctStandardFeeEurCents: '0', sctInstFeeEurCents: '0', monthlyTxCount: '25000' },
        { channel: 'API_CORPORATE', sctStandardFeeEurCents: '25', sctInstFeeEurCents: '25', monthlyTxCount: '5000' },
      ];

  const feeEvaluation = evaluateFeeParity({
    channelSchedules,
    vopFeeEurCents: input.vopFeeEurCents || '0',
    payerConfigurableLimitsEnabled: input.payerConfigurableLimitsEnabled !== false,
  });

  const psp = {
    id: generateId('psp'),
    legalName,
    lei: leiCheck.lei,
    bic: bicCheck.bic,
    memberState,
    ncaAuthority,
    pspType,
    eurozone: input.eurozone !== undefined ? Boolean(input.eurozone) : memberState !== 'PL' && memberState !== 'SE' && memberState !== 'DK',
    reachability24x7Verified: input.reachability24x7Verified !== false,
    epcVopSchemeMember: input.epcVopSchemeMember !== false,
    channelSchedules,
    vopFeeEurCents: toBigIntCents(input.vopFeeEurCents || '0').toString(),
    payerConfigurableLimitsEnabled: input.payerConfigurableLimitsEnabled !== false,
    feeEvaluation,
    status: 'PENDING_CERTIFICATION',
    certificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
    certifiedAt: null,
    certifiedBy: null,
  };

  state.psps.push(psp);
  appendAudit(state, 'PSP_REGISTERED', actor, {
    pspId: psp.id,
    lei: psp.lei,
    bic: psp.bic,
    memberState: psp.memberState,
    feeParityCompliant: feeEvaluation.feeParityCompliant,
  });
  return psp;
}

function updatePspFeeSchedule(state, pspId, input, actor) {
  assertNotFrozen(state, 'update PSP fee schedule');
  const psp = getPspOrThrow(state, pspId);
  assertMemberStateAccess(actor, psp.memberState);

  if (Array.isArray(input.channelSchedules)) psp.channelSchedules = input.channelSchedules;
  if (input.vopFeeEurCents !== undefined) psp.vopFeeEurCents = toBigIntCents(input.vopFeeEurCents).toString();
  if (input.payerConfigurableLimitsEnabled !== undefined) {
    psp.payerConfigurableLimitsEnabled = Boolean(input.payerConfigurableLimitsEnabled);
  }
  if (input.reachability24x7Verified !== undefined) {
    psp.reachability24x7Verified = Boolean(input.reachability24x7Verified);
  }
  if (input.epcVopSchemeMember !== undefined) {
    psp.epcVopSchemeMember = Boolean(input.epcVopSchemeMember);
  }

  psp.feeEvaluation = evaluateFeeParity({
    channelSchedules: psp.channelSchedules,
    vopFeeEurCents: psp.vopFeeEurCents,
    payerConfigurableLimitsEnabled: psp.payerConfigurableLimitsEnabled,
  });
  psp.updatedAt = new Date().toISOString();
  psp.updatedBy = actor.id;

  appendAudit(state, 'PSP_FEE_SCHEDULE_UPDATED', actor, {
    pspId: psp.id,
    feeParityCompliant: psp.feeEvaluation.feeParityCompliant,
    totalExcessLiabilityEurCents: psp.feeEvaluation.totalExcessLiabilityEurCents,
  });
  return psp;
}

function certifyPspReadiness(state, pspId, actor) {
  assertNotFrozen(state, 'certify PSP readiness');
  const psp = getPspOrThrow(state, pspId);
  assertMemberStateAccess(actor, psp.memberState);
  if (psp.createdBy === actor.id) {
    throw httpError(
      409,
      'DUAL_CONTROL_SOD_VIOLATION',
      'Dual-control SoD violation: PSP creator cannot self-certify IPR/PSR readiness'
    );
  }
  if (!psp.feeEvaluation || !psp.feeEvaluation.feeParityCompliant) {
    throw httpError(
      409,
      'ART_5B_FEE_PARITY_BREACH',
      'Cannot certify PSP: Art. 5b SCT Inst fee-parity or Art. 5c(5) zero-fee VoP requirement failed'
    );
  }
  if (!psp.reachability24x7Verified || !psp.epcVopSchemeMember) {
    throw httpError(
      409,
      'PSP_REACHABILITY_INCOMPLETE',
      'Cannot certify PSP: 24/7/365 SCT Inst reachability and EPC VoP scheme membership are required'
    );
  }
  const cert = issueCertificate(state, 'PSPS1', {
    pspId: psp.id,
    legalName: psp.legalName,
    lei: psp.lei,
    bic: psp.bic,
    memberState: psp.memberState,
    pspType: psp.pspType,
    feeParityCompliant: true,
    vopFreeOfCharge: true,
    certifiedBy: actor.id,
  });
  psp.status = 'CERTIFIED';
  psp.certifiedAt = new Date().toISOString();
  psp.certifiedBy = actor.id;
  psp.certificate = cert.certificate;
  appendAudit(state, 'PSP_CERTIFIED', actor, {
    pspId: psp.id,
    kid: cert.kid,
  });
  return { psp, certificate: cert };
}

function executeVopCheck(state, input, actor) {
  assertNotFrozen(state, 'execute VoP check');
  const psp = getPspOrThrow(state, input.pspId);
  assertMemberStateAccess(actor, psp.memberState);

  const vopFeeEurCents = input.vopFeeEurCents !== undefined ? input.vopFeeEurCents : psp.vopFeeEurCents;
  const evaluation = evaluateVopMatch({
    iban: input.iban,
    suppliedName: input.suppliedName,
    registeredName: input.registeredName,
    registeredAliases: input.registeredAliases,
    suppliedLei: input.suppliedLei,
    registeredLei: input.registeredLei,
    payerType: input.payerType || 'CONSUMER',
    corporateBulkOptOut: Boolean(input.corporateBulkOptOut),
    accountStatus: input.accountStatus || 'ACTIVE',
    responseTimeMs: input.responseTimeMs !== undefined ? input.responseTimeMs : 145,
    vopFeeEurCents,
  });

  if (evaluation.violations.includes('CONSUMER_VOP_OPTOUT')) {
    throw httpError(
      403,
      'CONSUMER_VOP_OPTOUT',
      'EU 2024/886 Art. 5c(6) prohibits consumer VoP opt-out (allowed exclusively for corporate multi-order bulk packages)'
    );
  }

  const record = {
    id: generateId('vop'),
    pspId: psp.id,
    memberState: psp.memberState,
    payerType: String(input.payerType || 'CONSUMER').toUpperCase(),
    iban: evaluation.iban,
    suppliedName: String(input.suppliedName || ''),
    // Never store or expose registeredName in public response on NO_MATCH; keep internal ref only
    registeredNameMasked: evaluation.outcome === 'CLOSE_MATCH' ? evaluation.disclosedPayeeName : '[REDACTED_GDPR]',
    disclosedPayeeName: evaluation.disclosedPayeeName,
    outcome: evaluation.outcome,
    matchBasis: evaluation.matchBasis || null,
    similarityBps: evaluation.similarityBps,
    slaCompliant: evaluation.slaCompliant,
    responseTimeMs: evaluation.responseTimeMs,
    vopFeeEurCents: evaluation.vopFeeEurCents,
    liabilityShiftNotice: evaluation.liabilityShiftNotice,
    violations: evaluation.violations,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };

  const cert = issueCertificate(state, 'PSVP1', {
    vopId: record.id,
    pspId: psp.id,
    iban: record.iban,
    outcome: record.outcome,
    similarityBps: record.similarityBps,
    slaCompliant: record.slaCompliant,
    vopFeeEurCents: record.vopFeeEurCents,
  });
  record.certificate = cert.certificate;
  state.vopChecks.push(record);
  appendAudit(state, 'VOP_CHECK_EXECUTED', actor, {
    vopId: record.id,
    pspId: psp.id,
    outcome: record.outcome,
    similarityBps: record.similarityBps,
    slaCompliant: record.slaCompliant,
  });
  return { vop: record, certificate: cert };
}

function recordInstantTransfer(state, input, actor) {
  assertNotFrozen(state, 'record SEPA Instant transfer');
  const psp = getPspOrThrow(state, input.pspId);
  assertMemberStateAccess(actor, psp.memberState);

  let linkedVop = null;
  if (input.vopCheckId) {
    linkedVop = (state.vopChecks || []).find((v) => v.id === input.vopCheckId && v.pspId === psp.id);
    if (!linkedVop) {
      throw httpError(404, 'VOP_CHECK_NOT_FOUND', `VoP check ${input.vopCheckId} not found for PSP ${psp.id}`);
    }
  }

  const vopOutcome = linkedVop ? linkedVop.outcome : String(input.vopOutcome || 'MISSING').toUpperCase();
  const evaluation = evaluateInstantTransfer({
    payerIban: input.payerIban,
    payeeIban: input.payeeIban,
    amountEurCents: input.amountEurCents,
    feeChargedEurCents: input.feeChargedEurCents !== undefined ? input.feeChargedEurCents : '0',
    standardSctFeeEurCents: input.standardSctFeeEurCents !== undefined ? input.standardSctFeeEurCents : '0',
    payerMaxLimitEurCents: input.payerMaxLimitEurCents || '10000000',
    elapsedMs: input.elapsedMs !== undefined ? input.elapsedMs : 1250,
    vopOutcome,
    payerOverrideConfirmed: Boolean(input.payerOverrideConfirmed),
    perTxSanctionsPerformed: Boolean(input.perTxSanctionsPerformed),
  });

  const tx = {
    id: generateId('sct'),
    pspId: psp.id,
    memberState: psp.memberState,
    endToEndId: String(input.endToEndId || `E2E-${Date.now()}`).trim(),
    payerIban: validateIban(input.payerIban).iban,
    payeeIban: validateIban(input.payeeIban).iban,
    vopCheckId: linkedVop ? linkedVop.id : null,
    channel: String(input.channel || 'ONLINE_BANKING').toUpperCase(),
    ...evaluation,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };

  const cert = issueCertificate(state, 'PSIN1', {
    transferId: tx.id,
    pspId: psp.id,
    endToEndId: tx.endToEndId,
    amountEurCents: tx.amountEurCents,
    elapsedMs: tx.elapsedMs,
    sla10sCompliant: tx.sla10sCompliant,
    feeParityCompliant: tx.feeParityCompliant,
    status: tx.status,
  });
  tx.certificate = cert.certificate;
  state.transfers.push(tx);
  appendAudit(state, 'SCT_INST_TRANSFER_RECORDED', actor, {
    transferId: tx.id,
    pspId: psp.id,
    status: tx.status,
    elapsedMs: tx.elapsedMs,
    violations: tx.violations,
  });
  return { transfer: tx, certificate: cert };
}

function runDailySanctionsSweep(state, input, actor) {
  assertNotFrozen(state, 'run Art. 5d daily sanctions sweep');
  const psp = getPspOrThrow(state, input.pspId);
  assertMemberStateAccess(actor, psp.memberState);

  const customers = Array.isArray(input.customers) ? input.customers : [];
  const sanctionsList = Array.isArray(input.sanctionsList) ? input.sanctionsList : [];
  const evaluation = evaluateDailySanctionsSweep({
    customers,
    sanctionsList,
    hoursSincePreviousSweep: input.hoursSincePreviousSweep !== undefined ? Number(input.hoursSincePreviousSweep) : 23,
    txScreeningDisabledVerified: input.txScreeningDisabledVerified !== false,
    triggeredByListUpdate: Boolean(input.triggeredByListUpdate),
  });

  const sweep = {
    id: generateId('swp'),
    pspId: psp.id,
    memberState: psp.memberState,
    euSanctionsListVersion: String(input.euSanctionsListVersion || 'EU-CFSP-2026-12-07').trim(),
    ...evaluation,
    status: 'PENDING_CERTIFICATION',
    certificate: null,
    executedAt: new Date().toISOString(),
    createdBy: actor.id,
    certifiedAt: null,
    certifiedBy: null,
  };

  state.sanctionsSweeps.push(sweep);
  appendAudit(state, 'ART5D_SANCTIONS_SWEEP_EXECUTED', actor, {
    sweepId: sweep.id,
    pspId: psp.id,
    art5dCompliant: sweep.art5dCompliant,
    hitsDetected: sweep.hitsDetected,
  });
  return sweep;
}

function certifySanctionsSweep(state, sweepId, actor) {
  assertNotFrozen(state, 'certify Art. 5d sanctions sweep');
  const sweep = (state.sanctionsSweeps || []).find((s) => s.id === sweepId);
  if (!sweep) throw httpError(404, 'SWEEP_NOT_FOUND', `Sanctions sweep ${sweepId} not found`);
  assertMemberStateAccess(actor, sweep.memberState);
  if (sweep.createdBy === actor.id) {
    throw httpError(
      409,
      'DUAL_CONTROL_SOD_VIOLATION',
      'Dual-control SoD violation: sweep operator cannot self-certify Art. 5d daily sanctions sweep'
    );
  }
  if (!sweep.art5dCompliant) {
    throw httpError(
      409,
      'ART5D_SWEEP_NON_COMPLIANT',
      `Cannot certify Art. 5d sweep with violations: ${sweep.violations.join(', ')}`
    );
  }
  const cert = issueCertificate(state, 'PSSW1', {
    sweepId: sweep.id,
    pspId: sweep.pspId,
    euSanctionsListVersion: sweep.euSanctionsListVersion,
    totalCustomersScreened: sweep.totalCustomersScreened,
    hitsDetected: sweep.hitsDetected,
    txScreeningDisabledVerified: sweep.txScreeningDisabledVerified,
    certifiedBy: actor.id,
  });
  sweep.status = 'CERTIFIED';
  sweep.certifiedAt = new Date().toISOString();
  sweep.certifiedBy = actor.id;
  sweep.certificate = cert.certificate;
  appendAudit(state, 'ART5D_SANCTIONS_SWEEP_CERTIFIED', actor, {
    sweepId: sweep.id,
    pspId: sweep.pspId,
    kid: cert.kid,
  });
  return { sweep, certificate: cert };
}

function submitAppFraudClaim(state, input, actor) {
  assertNotFrozen(state, 'submit APP fraud claim');
  const psp = getPspOrThrow(state, input.pspId);
  assertMemberStateAccess(actor, psp.memberState);

  const evaluation = evaluateAppFraudClaim({
    amountEurCents: input.amountEurCents,
    fraudScenario: input.fraudScenario || 'BANK_IMPERSONATION',
    payerType: input.payerType || 'CONSUMER',
    vopPerformed: input.vopPerformed !== false,
    vopMisreported: Boolean(input.vopMisreported),
    vopOutcome: input.vopOutcome || 'MATCH',
    payerOverrodeNoMatch: Boolean(input.payerOverrodeNoMatch),
    grossNegligenceProven: Boolean(input.grossNegligenceProven),
    policeReportFiled: Boolean(input.policeReportFiled),
    ecpNotified: Boolean(input.ecpNotified),
    reportedAt: input.reportedAt || new Date().toISOString(),
  });

  if (!evaluation.valid) {
    throw httpError(400, 'INVALID_APP_FRAUD_CLAIM', 'amountEurCents must be positive integer EUR cents');
  }

  const claim = {
    id: generateId('frd'),
    pspId: psp.id,
    memberState: psp.memberState,
    transferId: input.transferId || null,
    claimantRef: String(input.claimantRef || 'PSU-ANON').trim(),
    spoofedChannel: String(input.spoofedChannel || 'CALLER_ID_SMS').trim(),
    ...evaluation,
    status: 'PENDING_DECISION',
    certificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
    decidedAt: null,
    decidedBy: null,
  };

  state.fraudClaims.push(claim);
  appendAudit(state, 'APP_FRAUD_CLAIM_SUBMITTED', actor, {
    claimId: claim.id,
    pspId: psp.id,
    liabilityParty: claim.liabilityParty,
    refundEurCents: claim.refundEurCents,
  });
  return claim;
}

function decideAppFraudClaim(state, claimId, input, actor) {
  assertNotFrozen(state, 'approve APP fraud determination');
  const claim = (state.fraudClaims || []).find((c) => c.id === claimId);
  if (!claim) throw httpError(404, 'FRAUD_CLAIM_NOT_FOUND', `APP fraud claim ${claimId} not found`);
  assertMemberStateAccess(actor, claim.memberState);
  if (claim.createdBy === actor.id) {
    throw httpError(
      409,
      'DUAL_CONTROL_SOD_VIOLATION',
      'Dual-control SoD violation: claim intake officer cannot self-approve PSR Art. 59 reimbursement'
    );
  }
  const decision = String((input && input.decision) || 'SETTLE').toUpperCase();
  if (
    decision === 'DENY' &&
    (claim.liabilityParty === 'PSP_LIABLE_IMPERSONATION' || claim.liabilityParty === 'PSP_LIABLE_VOP_DEFECT')
  ) {
    throw httpError(
      403,
      'PSR_ART59_IMPERSONATION_REFUND_DENIAL',
      'Non-waivable PSR Art. 59 / Art. 5c(8) rule: cannot deny mandatory refund without proven gross negligence'
    );
  }

  const cert = issueCertificate(state, 'PSFR1', {
    claimId: claim.id,
    pspId: claim.pspId,
    liabilityParty: claim.liabilityParty,
    refundEurCents: claim.refundEurCents,
    journalBalanced: claim.journalBalanced,
    decision,
    decidedBy: actor.id,
  });
  claim.status = decision === 'DENY' ? 'CLOSED_PAYER_LIABLE' : 'REIMBURSEMENT_CERTIFIED';
  claim.decidedAt = new Date().toISOString();
  claim.decidedBy = actor.id;
  claim.certificate = cert.certificate;
  appendAudit(state, 'APP_FRAUD_CLAIM_DECIDED', actor, {
    claimId: claim.id,
    pspId: claim.pspId,
    status: claim.status,
    refundEurCents: claim.refundEurCents,
    kid: cert.kid,
  });
  return { claim, certificate: cert };
}

function requestWaiver(state, input, actor) {
  assertNotFrozen(state, 'request operational waiver');
  const psp = getPspOrThrow(state, input.pspId);
  assertMemberStateAccess(actor, psp.memberState);
  const waiverType = String(input.waiverType || '').trim().toUpperCase();
  const reason = String(input.reason || '').trim();
  const durationDays = Math.min(90, Math.max(1, Number(input.durationDays || 30)));

  if (NON_WAIVABLE_PROHIBITIONS.has(waiverType)) {
    throw httpError(
      403,
      'STATUTORY_PROHIBITION_NON_WAIVABLE',
      `Statutory EU 2024/886 / PSR requirement "${waiverType}" CANNOT be waived under any operational exception`
    );
  }
  if (!ALLOWED_WAIVER_TYPES.has(waiverType)) {
    throw httpError(
      400,
      'INVALID_WAIVER_TYPE',
      `Unsupported waiverType "${waiverType}". Allowed: ${Array.from(ALLOWED_WAIVER_TYPES).join(', ')}`
    );
  }
  if (!reason) throw httpError(400, 'WAIVER_REASON_REQUIRED', 'Waiver justification reason is required');

  const waiver = {
    id: generateId('wav'),
    pspId: psp.id,
    memberState: psp.memberState,
    waiverType,
    reason,
    durationDays,
    status: 'PENDING_APPROVAL',
    expiresAt: new Date(Date.now() + durationDays * 86400 * 1000).toISOString(),
    certificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
    approvedAt: null,
    approvedBy: null,
  };
  state.waivers.push(waiver);
  appendAudit(state, 'WAIVER_REQUESTED', actor, {
    waiverId: waiver.id,
    pspId: psp.id,
    waiverType,
  });
  return waiver;
}

function approveWaiver(state, waiverId, actor) {
  assertNotFrozen(state, 'approve operational waiver');
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) throw httpError(404, 'WAIVER_NOT_FOUND', `Waiver ${waiverId} not found`);
  assertMemberStateAccess(actor, waiver.memberState);
  if (waiver.createdBy === actor.id) {
    throw httpError(
      409,
      'DUAL_CONTROL_SOD_VIOLATION',
      'Dual-control SoD violation: waiver requester cannot self-approve operational waiver'
    );
  }
  const cert = issueCertificate(state, 'PSWA1', {
    waiverId: waiver.id,
    pspId: waiver.pspId,
    waiverType: waiver.waiverType,
    expiresAt: waiver.expiresAt,
    approvedBy: actor.id,
  });
  waiver.status = 'APPROVED';
  waiver.approvedAt = new Date().toISOString();
  waiver.approvedBy = actor.id;
  waiver.certificate = cert.certificate;
  appendAudit(state, 'WAIVER_APPROVED', actor, {
    waiverId: waiver.id,
    pspId: waiver.pspId,
    kid: cert.kid,
  });
  return { waiver, certificate: cert };
}

function setSupervisoryFreeze(state, frozen, reason, actor) {
  if (!state.governance) state.governance = { supervisoryFreeze: false, freezeReason: null };
  state.governance.supervisoryFreeze = Boolean(frozen);
  state.governance.freezeReason = frozen ? String(reason || 'EBA / NCA Supervisory Halt Order') : null;
  state.governance.updatedAt = new Date().toISOString();
  state.governance.updatedBy = actor.id;
  appendAudit(state, frozen ? 'EBA_SUPERVISORY_FREEZE_ENABLED' : 'EBA_SUPERVISORY_FREEZE_CLEARED', actor, {
    supervisoryFreeze: state.governance.supervisoryFreeze,
    freezeReason: state.governance.freezeReason,
  });
  return state.governance;
}

function hasActiveWaiver(state, pspId, waiverType) {
  const now = Date.now();
  return (state.waivers || []).some(
    (w) => w.pspId === pspId && w.waiverType === waiverType && w.status === 'APPROVED' && Date.parse(w.expiresAt) > now
  );
}

function evaluatePspGate(state, pspId) {
  const psp = getPspOrThrow(state, pspId);
  const supervisoryFreeze = Boolean(state.governance && state.governance.supervisoryFreeze);
  const blockers = [];

  if (supervisoryFreeze) {
    blockers.push(`EBA_SUPERVISORY_FREEZE: ${state.governance.freezeReason || 'Active Supervisory Halt'}`);
  }
  if (psp.status !== 'CERTIFIED') {
    blockers.push('PSP_NOT_CERTIFIED_PSPS1');
  }
  if (!psp.feeEvaluation || !psp.feeEvaluation.feeParityCompliant) {
    blockers.push('ART_5B_FEE_PARITY_OR_VOP_FEE_BREACH');
  }
  if (!psp.reachability24x7Verified) {
    blockers.push('ART_5A_24X7_REACHABILITY_UNVERIFIED');
  }

  const pspSweeps = (state.sanctionsSweeps || []).filter((s) => s.pspId === psp.id);
  const latestCertifiedSweep = pspSweeps
    .filter((s) => s.status === 'CERTIFIED' && s.art5dCompliant)
    .sort((a, b) => Date.parse(b.executedAt) - Date.parse(a.executedAt))[0];
  if (!latestCertifiedSweep) {
    blockers.push('ART_5D_CERTIFIED_DAILY_SWEEP_MISSING');
  } else {
    const ageHours = (Date.now() - Date.parse(latestCertifiedSweep.executedAt)) / 3600000;
    if (ageHours > 24 || latestCertifiedSweep.hoursSincePreviousSweep > 24) {
      blockers.push('ART_5D_DAILY_SWEEP_OVERDUE_24H');
    }
  }

  const pspVops = (state.vopChecks || []).filter((v) => v.pspId === psp.id);
  const vopFeeViolations = pspVops.filter((v) => v.violations.includes('ART_5C_VOP_FEE_CHARGED'));
  if (vopFeeViolations.length > 0) {
    blockers.push(`ART_5C_VOP_FEE_CHARGED (${vopFeeViolations.length})`);
  }
  const vopSlaBreaches = pspVops.filter((v) => !v.slaCompliant);
  if (vopSlaBreaches.length > 0 && !hasActiveWaiver(state, psp.id, 'VOP_LATENCY_DEGRADATION_WINDOW')) {
    blockers.push(`EPC_VOP_SLA_5000MS_BREACH (${vopSlaBreaches.length})`);
  }

  const pspTransfers = (state.transfers || []).filter((t) => t.pspId === psp.id);
  const txViolations = pspTransfers.filter((t) => t.status === 'SETTLED_NON_COMPLIANT');
  if (txViolations.length > 0) {
    blockers.push(`SCT_INST_NON_COMPLIANT_SETTLEMENTS (${txViolations.length})`);
  }

  const pendingMandatoryRefunds = (state.fraudClaims || []).filter(
    (c) =>
      c.pspId === psp.id &&
      c.status === 'PENDING_DECISION' &&
      (c.liabilityParty === 'PSP_LIABLE_IMPERSONATION' || c.liabilityParty === 'PSP_LIABLE_VOP_DEFECT')
  );
  if (pendingMandatoryRefunds.length > 0) {
    blockers.push(`PSR_ART59_UNSETTLED_MANDATORY_REFUNDS (${pendingMandatoryRefunds.length})`);
  }

  let decision = 'PASS';
  if (supervisoryFreeze) decision = 'FROZEN';
  else if (blockers.length > 0) decision = 'BLOCKED';

  return {
    pspId: psp.id,
    legalName: psp.legalName,
    lei: psp.lei,
    bic: psp.bic,
    memberState: psp.memberState,
    pspType: psp.pspType,
    decision,
    supervisoryFreeze,
    blockers,
    metrics: {
      vopChecksTotal: pspVops.length,
      transfersTotal: pspTransfers.length,
      certifiedSweeps: pspSweeps.filter((s) => s.status === 'CERTIFIED').length,
      pendingMandatoryRefunds: pendingMandatoryRefunds.length,
      feeParityCompliant: Boolean(psp.feeEvaluation && psp.feeEvaluation.feeParityCompliant),
    },
    evaluatedAt: new Date().toISOString(),
  };
}

function runPostureRadar(state, actor, options = {}) {
  const force = Boolean(options.force);
  const now = Date.now();
  const lastRun = state.radar && state.radar.lastRunAt ? Date.parse(state.radar.lastRunAt) : 0;
  if (!force && lastRun && now - lastRun < RADAR_COOLDOWN_MS) {
    const remainingSec = Math.ceil((RADAR_COOLDOWN_MS - (now - lastRun)) / 1000);
    const err = httpError(
      429,
      'RADAR_COOLDOWN_ACTIVE',
      `Posture Radar 24h cooldown active; retry in ${remainingSec}s or pass force:true`
    );
    err.retryAfterSeconds = remainingSec;
    throw err;
  }

  const gates = (state.psps || []).map((p) => evaluatePspGate(state, p.id));
  const passingPsps = gates.filter((g) => g.decision === 'PASS').length;
  const totalPsps = gates.length;
  const postureScorePct = totalPsps > 0 ? Math.round((passingPsps / totalPsps) * 100) : 100;

  const cert = issueCertificate(state, 'PSPR1', {
    totalPsps,
    passingPsps,
    postureScorePct,
    supervisoryFreeze: Boolean(state.governance && state.governance.supervisoryFreeze),
    totalVopChecks: (state.vopChecks || []).length,
    totalTransfers: (state.transfers || []).length,
    runBy: actor.id,
  });

  state.radar = {
    lastRunAt: new Date().toISOString(),
    lastRunBy: actor.id,
    postureScorePct,
    passingPsps,
    totalPsps,
    certificate: cert.certificate,
    gates,
  };
  appendAudit(state, 'POSTURE_RADAR_EXECUTED', actor, {
    postureScorePct,
    passingPsps,
    totalPsps,
    kid: cert.kid,
  });
  return { radar: state.radar, certificate: cert };
}

function createPortalInvite(state, input, actor) {
  const psp = getPspOrThrow(state, input.pspId);
  assertMemberStateAccess(actor, psp.memberState);
  const externalRole = String(input.externalRole || 'NCA_EBA_SUPERVISOR').trim().toUpperCase();
  if (!ALLOWED_PORTAL_ROLES.has(externalRole)) {
    throw httpError(
      400,
      'INVALID_PORTAL_ROLE',
      `Unsupported externalRole "${externalRole}". Allowed: ${Array.from(ALLOWED_PORTAL_ROLES).join(', ')}`
    );
  }
  const pin = String(input.pin || '').trim();
  if (pin.length < 6) {
    throw httpError(400, 'WEAK_PORTAL_PIN', 'Portal access PIN must be at least 6 characters');
  }
  const invite = {
    id: generateId('inv'),
    pspId: psp.id,
    memberState: psp.memberState,
    externalRole,
    recipientName: String(input.recipientName || 'EBA / NCA Supervisory Inspector').trim(),
    pinHash: hashPin(pin),
    status: 'ACTIVE',
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  state.portalInvites.push(invite);
  appendAudit(state, 'PORTAL_INVITE_CREATED', actor, {
    inviteId: invite.id,
    pspId: psp.id,
    externalRole,
  });
  return {
    id: invite.id,
    pspId: invite.pspId,
    memberState: invite.memberState,
    externalRole: invite.externalRole,
    recipientName: invite.recipientName,
    status: invite.status,
    createdAt: invite.createdAt,
  };
}

function authenticatePortalInvite(state, inviteId, pin) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite || invite.status !== 'ACTIVE') {
    throw httpError(401, 'INVALID_PORTAL_CREDENTIALS', 'Invalid or revoked portal invite');
  }
  if (!verifyPin(pin, invite.pinHash)) {
    throw httpError(401, 'INVALID_PORTAL_CREDENTIALS', 'Invalid portal access PIN');
  }
  const issued = issuePortalToken(state, {
    inviteId: invite.id,
    pspId: invite.pspId,
    memberState: invite.memberState,
    externalRole: invite.externalRole,
    recipientName: invite.recipientName,
  });
  appendAudit(state, 'PORTAL_SESSION_AUTHENTICATED', { id: invite.id, role: invite.externalRole, memberStateScope: invite.memberState }, {
    inviteId: invite.id,
    pspId: invite.pspId,
    jti: issued.jti,
  });
  return {
    token: issued.token,
    jti: issued.jti,
    inviteId: invite.id,
    pspId: invite.pspId,
    externalRole: invite.externalRole,
    recipientName: invite.recipientName,
    expiresAt: new Date(issued.payload.exp * 1000).toISOString(),
  };
}

function revokePortalTokenOrInvite(state, input, actor) {
  const sec = ensureSigningKeys(state);
  if (input.jti) {
    if (!sec.revokedPortalJtis.includes(input.jti)) {
      sec.revokedPortalJtis.push(String(input.jti));
    }
  }
  let invite = null;
  if (input.inviteId) {
    invite = (state.portalInvites || []).find((i) => i.id === input.inviteId);
    if (!invite) throw httpError(404, 'PORTAL_INVITE_NOT_FOUND', `Portal invite ${input.inviteId} not found`);
    assertMemberStateAccess(actor, invite.memberState);
    invite.status = 'REVOKED';
    invite.revokedAt = new Date().toISOString();
    invite.revokedBy = actor.id;
  }
  appendAudit(state, 'PORTAL_ACCESS_REVOKED', actor, {
    inviteId: input.inviteId || null,
    jti: input.jti || null,
  });
  return {
    revoked: true,
    inviteId: input.inviteId || null,
    jti: input.jti || null,
  };
}

function getPortalWorkspace(state, portalAuth, requestedPspId = null) {
  const scopedPspId = portalAuth.payload.pspId;
  if (requestedPspId && requestedPspId !== scopedPspId) {
    throw httpError(
      403,
      'PORTAL_CROSS_PSP_FORBIDDEN',
      `Zero-leakage portal isolation: session scoped to ${scopedPspId} cannot access ${requestedPspId}`
    );
  }
  const psp = getPspOrThrow(state, scopedPspId);
  const gate = evaluatePspGate(state, psp.id);
  const vopChecks = (state.vopChecks || []).filter((v) => v.pspId === psp.id);
  const transfers = (state.transfers || []).filter((t) => t.pspId === psp.id);
  const sanctionsSweeps = (state.sanctionsSweeps || []).filter((s) => s.pspId === psp.id);
  const fraudClaims = (state.fraudClaims || []).filter((c) => c.pspId === psp.id);

  return {
    session: {
      inviteId: portalAuth.payload.inviteId,
      externalRole: portalAuth.payload.externalRole,
      recipientName: portalAuth.payload.recipientName,
      pspId: psp.id,
    },
    psp: {
      id: psp.id,
      legalName: psp.legalName,
      lei: psp.lei,
      bic: psp.bic,
      memberState: psp.memberState,
      pspType: psp.pspType,
      status: psp.status,
      feeEvaluation: psp.feeEvaluation,
      certificate: psp.certificate,
    },
    gate,
    vopChecks,
    transfers,
    sanctionsSweeps,
    fraudClaims,
  };
}

function getOverview(state, actor) {
  const visiblePsps = (state.psps || []).filter((p) => canAccessMemberState(actor, p.memberState));
  const visibleIds = new Set(visiblePsps.map((p) => p.id));
  const gates = visiblePsps.map((p) => evaluatePspGate(state, p.id));
  const visibleVops = (state.vopChecks || []).filter((v) => visibleIds.has(v.pspId));
  const visibleTransfers = (state.transfers || []).filter((t) => visibleIds.has(t.pspId));
  const visibleSweeps = (state.sanctionsSweeps || []).filter((s) => visibleIds.has(s.pspId));
  const visibleFraud = (state.fraudClaims || []).filter((c) => visibleIds.has(c.pspId));

  const totalRefundLiabilityCents = visibleFraud.reduce((acc, c) => acc + toBigIntCents(c.refundEurCents), 0n);
  const passingPsps = gates.filter((g) => g.decision === 'PASS').length;
  const sla10sCompliantCount = visibleTransfers.filter((t) => t.sla10sCompliant).length;

  return {
    product: 'PSRForge',
    regulation: 'EU 2024/886 (IPR) & PSD3/PSR',
    supervisoryFreeze: Boolean(state.governance && state.governance.supervisoryFreeze),
    freezeReason: (state.governance && state.governance.freezeReason) || null,
    kpis: {
      totalPsps: visiblePsps.length,
      passingPsps,
      postureScorePct: visiblePsps.length > 0 ? Math.round((passingPsps / visiblePsps.length) * 100) : 100,
      vopChecksTotal: visibleVops.length,
      vopExactOrCloseMatches: visibleVops.filter((v) => v.outcome === 'MATCH' || v.outcome === 'CLOSE_MATCH').length,
      transfersTotal: visibleTransfers.length,
      sctInst10sSlaPct:
        visibleTransfers.length > 0 ? Math.round((sla10sCompliantCount / visibleTransfers.length) * 100) : 100,
      certifiedDailySweeps: visibleSweeps.filter((s) => s.status === 'CERTIFIED').length,
      appFraudClaimsTotal: visibleFraud.length,
      appFraudLiabilityEurCents: totalRefundLiabilityCents.toString(),
    },
    gates,
    latestRadarAt: (state.radar && state.radar.lastRunAt) || null,
    latestRadarCert: (state.radar && state.radar.certificate) || null,
  };
}

function getPublicPosture(state) {
  const gates = (state.psps || []).map((p) => evaluatePspGate(state, p.id));
  const passingPsps = gates.filter((g) => g.decision === 'PASS').length;
  const totalPsps = gates.length;
  const vops = state.vopChecks || [];
  const transfers = state.transfers || [];
  const slaPass = transfers.filter((t) => t.sla10sCompliant).length;
  return {
    product: 'PSRForge',
    regulation: 'EU 2024/886 (IPR) & PSD3/PSR',
    totalPsps,
    passingPsps,
    postureScorePct: totalPsps > 0 ? Math.round((passingPsps / totalPsps) * 100) : 100,
    vopSlaCompliantPct:
      vops.length > 0 ? Math.round((vops.filter((v) => v.slaCompliant).length / vops.length) * 100) : 100,
    sctInst10sSlaPct: transfers.length > 0 ? Math.round((slaPass / transfers.length) * 100) : 100,
    supervisoryFreeze: Boolean(state.governance && state.governance.supervisoryFreeze),
    latestRadarAt: (state.radar && state.radar.lastRunAt) || null,
  };
}

module.exports = {
  RADAR_COOLDOWN_MS,
  ALLOWED_PORTAL_ROLES,
  assertMemberStateAccess,
  registerPsp,
  updatePspFeeSchedule,
  certifyPspReadiness,
  executeVopCheck,
  recordInstantTransfer,
  runDailySanctionsSweep,
  certifySanctionsSweep,
  submitAppFraudClaim,
  decideAppFraudClaim,
  requestWaiver,
  approveWaiver,
  setSupervisoryFreeze,
  evaluatePspGate,
  runPostureRadar,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalTokenOrInvite,
  getPortalWorkspace,
  getOverview,
  getPublicPosture,
};
