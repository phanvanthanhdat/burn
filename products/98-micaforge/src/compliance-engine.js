'use strict';

const {
  generateId,
  issueCertificate,
  hashPin,
  verifyPin,
  issuePortalToken,
  appendAudit,
  canAccessMemberState,
  ensureSigningKeys,
} = require('./security');
const {
  NON_WAIVABLE_PROHIBITIONS,
  ALLOWED_WAIVER_TYPES,
  validateLei,
  validateDti,
  evaluateCaspPrudential,
  evaluateTokenReserve,
  validateWhitepaper,
  evaluateTravelRuleTransfer,
  toBigInt,
} = require('./mica-engine');

const RADAR_COOLDOWN_MS = 24 * 60 * 60 * 1000;

function assertFound(obj, label, code) {
  if (!obj) {
    const err = new Error(`${label} not found`);
    err.status = 404;
    err.code = code || 'NOT_FOUND';
    throw err;
  }
  return obj;
}

function assertMemberStateAccess(actor, memberState) {
  if (!canAccessMemberState(actor, memberState)) {
    const err = new Error(`Access denied for Member State "${memberState}" under scope "${actor.memberStateScope}"`);
    err.status = 403;
    err.code = 'MEMBER_STATE_FORBIDDEN';
    throw err;
  }
}

function registerCasp(state, input, actor) {
  const legalName = String(input.legalName || '').trim();
  const memberState = String(input.memberState || 'DE').trim().toUpperCase();
  assertMemberStateAccess(actor, memberState);

  if (!legalName) {
    const err = new Error('legalName is required');
    err.status = 400;
    err.code = 'INVALID_CASP';
    throw err;
  }
  const leiCheck = validateLei(input.lei);
  if (!leiCheck.valid) {
    const err = new Error(leiCheck.error);
    err.status = 400;
    err.code = 'INVALID_LEI';
    throw err;
  }
  const prudential = evaluateCaspPrudential({
    services: input.services || ['TRANSFER_SERVICES'],
    fixedOverheadsEurCents: input.fixedOverheadsEurCents || '0',
    availableOwnFundsEurCents: input.availableOwnFundsEurCents || '0',
    annualTurnoverEurCents: input.annualTurnoverEurCents || '0',
  });
  if (!prudential.valid) {
    const err = new Error(prudential.error);
    err.status = 400;
    err.code = 'INVALID_PRUDENTIAL_INPUT';
    throw err;
  }

  const casp = {
    id: generateId('casp'),
    legalName,
    lei: leiCheck.lei,
    memberState,
    ncaName: String(input.ncaName || `${memberState} NCA`).trim(),
    authorizationNumber: String(input.authorizationNumber || `PENDING-${memberState}`).trim(),
    authorizationStatus: String(input.authorizationStatus || 'UNDER_REVIEW').toUpperCase(),
    passportedMemberStates: Array.isArray(input.passportedMemberStates) && input.passportedMemberStates.length > 0
      ? input.passportedMemberStates.map((m) => String(m).toUpperCase())
      : [memberState],
    clientAssetSegregationVerified: input.clientAssetSegregationVerified !== false,
    services: prudential.services,
    fixedOverheadsEurCents: String(input.fixedOverheadsEurCents || '0'),
    availableOwnFundsEurCents: String(input.availableOwnFundsEurCents || '0'),
    annualTurnoverEurCents: String(input.annualTurnoverEurCents || '0'),
    prudential,
    certificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  state.casps.push(casp);
  appendAudit(state, 'CASP_REGISTERED', actor, {
    caspId: casp.id,
    lei: casp.lei,
    memberState: casp.memberState,
    prudentialClass: prudential.prudentialClass,
    prudentialCompliant: prudential.prudentialCompliant,
  });
  return casp;
}

function updateCaspPrudential(state, caspId, input, actor) {
  const casp = assertFound(state.casps.find((c) => c.id === caspId), `CASP ${caspId}`, 'CASP_NOT_FOUND');
  assertMemberStateAccess(actor, casp.memberState);

  if (input.services !== undefined) casp.services = input.services;
  if (input.fixedOverheadsEurCents !== undefined) casp.fixedOverheadsEurCents = String(input.fixedOverheadsEurCents);
  if (input.availableOwnFundsEurCents !== undefined) casp.availableOwnFundsEurCents = String(input.availableOwnFundsEurCents);
  if (input.annualTurnoverEurCents !== undefined) casp.annualTurnoverEurCents = String(input.annualTurnoverEurCents);
  if (input.authorizationStatus !== undefined) casp.authorizationStatus = String(input.authorizationStatus).toUpperCase();
  if (input.authorizationNumber !== undefined) casp.authorizationNumber = String(input.authorizationNumber).trim();
  if (input.clientAssetSegregationVerified !== undefined) {
    casp.clientAssetSegregationVerified = Boolean(input.clientAssetSegregationVerified);
  }
  if (Array.isArray(input.passportedMemberStates)) {
    casp.passportedMemberStates = input.passportedMemberStates.map((m) => String(m).toUpperCase());
  }

  const prudential = evaluateCaspPrudential({
    services: casp.services,
    fixedOverheadsEurCents: casp.fixedOverheadsEurCents,
    availableOwnFundsEurCents: casp.availableOwnFundsEurCents,
    annualTurnoverEurCents: casp.annualTurnoverEurCents,
  });
  if (!prudential.valid) {
    const err = new Error(prudential.error);
    err.status = 400;
    err.code = 'INVALID_PRUDENTIAL_INPUT';
    throw err;
  }
  casp.prudential = prudential;
  casp.updatedAt = new Date().toISOString();
  appendAudit(state, 'CASP_PRUDENTIAL_UPDATED', actor, {
    caspId: casp.id,
    prudentialCompliant: prudential.prudentialCompliant,
    authorizationStatus: casp.authorizationStatus,
  });
  return casp;
}

function certifyCaspAuthorization(state, caspId, actor) {
  const casp = assertFound(state.casps.find((c) => c.id === caspId), `CASP ${caspId}`, 'CASP_NOT_FOUND');
  assertMemberStateAccess(actor, casp.memberState);

  if (!casp.prudential.prudentialCompliant) {
    const err = new Error('Cannot issue MCAC1 certificate while Art. 67 own-funds prudential requirement has a shortfall');
    err.status = 409;
    err.code = 'PRUDENTIAL_SHORTFALL_BLOCK';
    throw err;
  }
  if (!casp.clientAssetSegregationVerified) {
    const err = new Error('Cannot certify CASP without Art. 70 client-asset segregation verification');
    err.status = 409;
    err.code = 'ART70_SEGREGATION_REQUIRED';
    throw err;
  }
  casp.authorizationStatus = 'AUTHORIZED';
  const issued = issueCertificate(state, 'MCAC1', {
    caspId: casp.id,
    lei: casp.lei,
    memberState: casp.memberState,
    prudentialClass: casp.prudential.prudentialClass,
    requiredOwnFundsEurCents: casp.prudential.requiredOwnFundsEurCents,
    availableOwnFundsEurCents: casp.prudential.availableOwnFundsEurCents,
    authorizationStatus: casp.authorizationStatus,
    certifiedBy: actor.id,
  });
  casp.certificate = issued.certificate;
  casp.certifiedAt = new Date().toISOString();
  casp.certifiedBy = actor.id;
  appendAudit(state, 'CASP_CERTIFIED_MCAC1', actor, { caspId: casp.id, kid: issued.kid });
  return { casp, certificate: issued.certificate, payload: issued.payload };
}

function createTokenReserve(state, input, actor) {
  const casp = assertFound(state.casps.find((c) => c.id === input.caspId), `CASP ${input.caspId}`, 'CASP_NOT_FOUND');
  assertMemberStateAccess(actor, casp.memberState);

  const tokenSymbol = String(input.tokenSymbol || '').trim().toUpperCase();
  const tokenName = String(input.tokenName || '').trim();
  if (!tokenSymbol || !tokenName) {
    const err = new Error('tokenSymbol and tokenName are required');
    err.status = 400;
    err.code = 'INVALID_RESERVE_INPUT';
    throw err;
  }
  const dtiCheck = validateDti(input.dti);
  if (!dtiCheck.valid) {
    const err = new Error(dtiCheck.error);
    err.status = 400;
    err.code = 'INVALID_DTI';
    throw err;
  }
  const evaluation = evaluateTokenReserve(input);
  if (!evaluation.valid) {
    const err = new Error(evaluation.error);
    err.status = 400;
    err.code = 'INVALID_RESERVE_INPUT';
    throw err;
  }
  const reserve = {
    id: generateId('res'),
    caspId: casp.id,
    memberState: casp.memberState,
    tokenSymbol,
    tokenName,
    dti: dtiCheck.dti,
    tokenType: evaluation.tokenType,
    referenceCurrency: evaluation.referenceCurrency,
    circulatingSupplyEurCents: evaluation.circulatingSupplyEurCents,
    holdersCount: String(input.holdersCount || '0'),
    avgDailyTxCount: String(input.avgDailyTxCount || '0'),
    avgDailyVolumeEurCents: String(input.avgDailyVolumeEurCents || '0'),
    designatedSignificant: Boolean(input.designatedSignificant),
    offersInterest: Boolean(input.offersInterest),
    holdings: Array.isArray(input.holdings) ? input.holdings : [],
    evaluation,
    attestationStatus: 'DRAFT',
    attestedBy: null,
    attestedAt: null,
    certificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  state.reserves.push(reserve);
  appendAudit(state, 'RESERVE_LEDGER_CREATED', actor, {
    reserveId: reserve.id,
    caspId: casp.id,
    tokenSymbol: reserve.tokenSymbol,
    backingRatioBps: evaluation.backingRatioBps,
    cashRatioBps: evaluation.cashRatioBps,
    compliant: evaluation.compliant,
  });
  return reserve;
}

function updateTokenReserve(state, reserveId, input, actor) {
  const reserve = assertFound(state.reserves.find((r) => r.id === reserveId), `Reserve ${reserveId}`, 'RESERVE_NOT_FOUND');
  assertMemberStateAccess(actor, reserve.memberState);

  if (input.circulatingSupplyEurCents !== undefined) reserve.circulatingSupplyEurCents = String(input.circulatingSupplyEurCents);
  if (input.holdings !== undefined) reserve.holdings = Array.isArray(input.holdings) ? input.holdings : reserve.holdings;
  if (input.holdersCount !== undefined) reserve.holdersCount = String(input.holdersCount);
  if (input.avgDailyTxCount !== undefined) reserve.avgDailyTxCount = String(input.avgDailyTxCount);
  if (input.avgDailyVolumeEurCents !== undefined) reserve.avgDailyVolumeEurCents = String(input.avgDailyVolumeEurCents);
  if (input.designatedSignificant !== undefined) reserve.designatedSignificant = Boolean(input.designatedSignificant);
  if (input.offersInterest !== undefined) reserve.offersInterest = Boolean(input.offersInterest);

  const evaluation = evaluateTokenReserve(reserve);
  if (!evaluation.valid) {
    const err = new Error(evaluation.error);
    err.status = 400;
    err.code = 'INVALID_RESERVE_INPUT';
    throw err;
  }
  reserve.evaluation = evaluation;
  reserve.attestationStatus = 'DRAFT';
  reserve.certificate = null;
  reserve.updatedAt = new Date().toISOString();
  appendAudit(state, 'RESERVE_LEDGER_UPDATED', actor, {
    reserveId: reserve.id,
    backingRatioBps: evaluation.backingRatioBps,
    cashRatioBps: evaluation.cashRatioBps,
    compliant: evaluation.compliant,
  });
  return reserve;
}

function attestTokenReserve(state, reserveId, actor) {
  const reserve = assertFound(state.reserves.find((r) => r.id === reserveId), `Reserve ${reserveId}`, 'RESERVE_NOT_FOUND');
  assertMemberStateAccess(actor, reserve.memberState);

  // Dual-Control segregation of duties
  if (reserve.createdBy === actor.id) {
    const err = new Error('Dual-control violation: Reserve creator cannot self-attest MCAR1 certificate');
    err.status = 409;
    err.code = 'DUAL_CONTROL_SELF_APPROVAL_BLOCKED';
    throw err;
  }
  if (!reserve.evaluation.compliant) {
    const err = new Error(`Cannot attest non-compliant reserve: ${reserve.evaluation.blockers.join('; ')}`);
    err.status = 409;
    err.code = 'RESERVE_NON_COMPLIANT';
    throw err;
  }

  const issued = issueCertificate(state, 'MCAR1', {
    reserveId: reserve.id,
    caspId: reserve.caspId,
    tokenSymbol: reserve.tokenSymbol,
    dti: reserve.dti,
    tokenType: reserve.tokenType,
    isSignificant: reserve.evaluation.isSignificant,
    backingRatioBps: reserve.evaluation.backingRatioBps,
    cashRatioBps: reserve.evaluation.cashRatioBps,
    compliant: true,
    attestedBy: actor.id,
  });
  reserve.attestationStatus = 'ATTESTED';
  reserve.attestedBy = actor.id;
  reserve.attestedAt = new Date().toISOString();
  reserve.certificate = issued.certificate;
  appendAudit(state, 'RESERVE_ATTESTED_MCAR1', actor, { reserveId: reserve.id, kid: issued.kid });
  return { reserve, certificate: issued.certificate, payload: issued.payload };
}

function createWhitepaper(state, input, actor) {
  const casp = assertFound(state.casps.find((c) => c.id === input.caspId), `CASP ${input.caspId}`, 'CASP_NOT_FOUND');
  assertMemberStateAccess(actor, casp.memberState);

  const title = String(input.title || '').trim();
  const tokenSymbol = String(input.tokenSymbol || '').trim().toUpperCase();
  if (!title || !tokenSymbol) {
    const err = new Error('title and tokenSymbol are required');
    err.status = 400;
    err.code = 'INVALID_WHITEPAPER_INPUT';
    throw err;
  }
  const issuerLei = input.issuerLei || casp.lei;
  const validation = validateWhitepaper({
    category: input.category || 'OTHER_CRYPTO',
    dti: input.dti,
    issuerLei,
    sections: input.sections || {},
    retailWithdrawalRight14d: Boolean(input.retailWithdrawalRight14d),
    sustainabilityDisclosure: input.sustainabilityDisclosure || null,
    esmaIxbrlReady: Boolean(input.esmaIxbrlReady),
  });
  if (!validation.valid) {
    const err = new Error(validation.error);
    err.status = 400;
    err.code = 'INVALID_WHITEPAPER_INPUT';
    throw err;
  }
  const wp = {
    id: generateId('wp'),
    caspId: casp.id,
    memberState: casp.memberState,
    title,
    tokenSymbol,
    category: validation.category,
    dti: String(input.dti || '').trim().toUpperCase(),
    issuerLei,
    retailWithdrawalRight14d: Boolean(input.retailWithdrawalRight14d),
    sustainabilityDisclosure: input.sustainabilityDisclosure || null,
    esmaIxbrlReady: Boolean(input.esmaIxbrlReady),
    sections: input.sections || {},
    validation,
    status: 'DRAFT',
    approvedBy: null,
    approvedAt: null,
    certificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  state.whitepapers.push(wp);
  appendAudit(state, 'WHITEPAPER_CREATED', actor, {
    whitepaperId: wp.id,
    caspId: casp.id,
    category: wp.category,
    esmaConformant: validation.esmaConformant,
  });
  return wp;
}

function approveWhitepaper(state, whitepaperId, actor) {
  const wp = assertFound(state.whitepapers.find((w) => w.id === whitepaperId), `Whitepaper ${whitepaperId}`, 'WHITEPAPER_NOT_FOUND');
  assertMemberStateAccess(actor, wp.memberState);

  if (wp.createdBy === actor.id) {
    const err = new Error('Dual-control violation: Whitepaper author cannot self-approve MCAW1 certificate');
    err.status = 409;
    err.code = 'DUAL_CONTROL_SELF_APPROVAL_BLOCKED';
    throw err;
  }
  if (!wp.validation.esmaConformant) {
    const err = new Error(`Whitepaper failed MiCA statutory validation: ${wp.validation.blockers.join('; ')}`);
    err.status = 409;
    err.code = 'WHITEPAPER_NON_CONFORMANT';
    throw err;
  }
  const issued = issueCertificate(state, 'MCAW1', {
    whitepaperId: wp.id,
    caspId: wp.caspId,
    dti: wp.dti,
    category: wp.category,
    completenessPct: wp.validation.completenessPct,
    esmaConformant: true,
    approvedBy: actor.id,
  });
  wp.status = 'APPROVED';
  wp.approvedBy = actor.id;
  wp.approvedAt = new Date().toISOString();
  wp.certificate = issued.certificate;
  appendAudit(state, 'WHITEPAPER_APPROVED_MCAW1', actor, { whitepaperId: wp.id, kid: issued.kid });
  return { whitepaper: wp, certificate: issued.certificate, payload: issued.payload };
}

function createTravelRuleTransfer(state, input, actor) {
  const casp = assertFound(state.casps.find((c) => c.id === input.caspId), `CASP ${input.caspId}`, 'CASP_NOT_FOUND');
  assertMemberStateAccess(actor, casp.memberState);

  const evaluation = evaluateTravelRuleTransfer(input);
  if (!evaluation.valid) {
    const err = new Error(evaluation.error);
    err.status = 400;
    err.code = 'INVALID_TFR_TRANSFER';
    throw err;
  }
  const tx = {
    id: generateId('tfr'),
    caspId: casp.id,
    memberState: casp.memberState,
    txHash: String(input.txHash || `0x${generateId('tx').replace('_', '')}`).trim(),
    assetSymbol: String(input.assetSymbol || 'EURR').trim().toUpperCase(),
    dti: input.dti ? String(input.dti).trim().toUpperCase() : null,
    direction: evaluation.direction,
    counterpartyType: evaluation.counterpartyType,
    counterpartyCaspLei: input.counterpartyCaspLei ? String(input.counterpartyCaspLei).trim().toUpperCase() : null,
    amountEurCents: evaluation.amountEurCents,
    originator: input.originator || {},
    beneficiary: input.beneficiary || {},
    selfHostedOwnershipProofMethod: input.selfHostedOwnershipProofMethod || null,
    selfHostedOwnershipProofVerified: Boolean(input.selfHostedOwnershipProofVerified),
    sanctionsHit: Boolean(input.sanctionsHit),
    evaluation,
    status: evaluation.decision === 'RELEASE' ? 'RELEASED' : evaluation.decision,
    certificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  if (evaluation.tfrCompliant) {
    tx.certificate = issueCertificate(state, 'MCAT1', {
      transferId: tx.id,
      caspId: tx.caspId,
      amountEurCents: tx.amountEurCents,
      counterpartyType: tx.counterpartyType,
      decision: evaluation.decision,
      tfrCompliant: true,
    }).certificate;
  }
  state.transfers.push(tx);
  appendAudit(state, 'TFR_TRANSFER_RECORDED', actor, {
    transferId: tx.id,
    caspId: casp.id,
    decision: evaluation.decision,
    amountEurCents: tx.amountEurCents,
  });
  return tx;
}

function verifyTransferSelfHostedProof(state, transferId, input, actor) {
  const tx = assertFound(state.transfers.find((t) => t.id === transferId), `Transfer ${transferId}`, 'TRANSFER_NOT_FOUND');
  assertMemberStateAccess(actor, tx.memberState);

  if (tx.sanctionsHit) {
    const err = new Error('Sanctioned transfer cannot be released via wallet ownership proof');
    err.status = 409;
    err.code = 'SANCTIONS_BLOCK_NON_OVERRIDABLE';
    throw err;
  }
  tx.selfHostedOwnershipProofMethod = String(input.method || 'AOPP_SIGNED_MESSAGE').toUpperCase();
  tx.selfHostedOwnershipProofVerified = Boolean(input.verified !== false);
  tx.selfHostedProofSignature = String(input.proofSignature || '').trim() || null;
  if (input.originator) tx.originator = { ...tx.originator, ...input.originator };
  if (input.beneficiary) tx.beneficiary = { ...tx.beneficiary, ...input.beneficiary };

  const evaluation = evaluateTravelRuleTransfer({
    direction: tx.direction,
    counterpartyType: tx.counterpartyType,
    counterpartyCaspLei: tx.counterpartyCaspLei,
    amountEurCents: tx.amountEurCents,
    originator: tx.originator,
    beneficiary: tx.beneficiary,
    selfHostedOwnershipProofMethod: tx.selfHostedOwnershipProofMethod,
    selfHostedOwnershipProofVerified: tx.selfHostedOwnershipProofVerified,
    sanctionsHit: tx.sanctionsHit,
  });
  tx.evaluation = evaluation;
  tx.status = evaluation.decision === 'RELEASE' ? 'RELEASED' : evaluation.decision;
  tx.updatedAt = new Date().toISOString();

  if (evaluation.tfrCompliant) {
    const issued = issueCertificate(state, 'MCAT1', {
      transferId: tx.id,
      caspId: tx.caspId,
      amountEurCents: tx.amountEurCents,
      counterpartyType: tx.counterpartyType,
      proofMethod: tx.selfHostedOwnershipProofMethod,
      decision: evaluation.decision,
      tfrCompliant: true,
    });
    tx.certificate = issued.certificate;
  }
  appendAudit(state, 'TFR_SELF_HOSTED_PROOF_VERIFIED', actor, {
    transferId: tx.id,
    method: tx.selfHostedOwnershipProofMethod,
    decision: evaluation.decision,
  });
  return tx;
}

function requestWaiver(state, input, actor) {
  const casp = assertFound(state.casps.find((c) => c.id === input.caspId), `CASP ${input.caspId}`, 'CASP_NOT_FOUND');
  assertMemberStateAccess(actor, casp.memberState);

  const waiverType = String(input.waiverType || '').trim().toUpperCase();
  if (NON_WAIVABLE_PROHIBITIONS.has(waiverType)) {
    const err = new Error(`Waiver type "${waiverType}" is a non-waivable MiCA / EU TFR statutory prohibition`);
    err.status = 409;
    err.code = 'NON_WAIVABLE_STATUTORY_PROHIBITION';
    throw err;
  }
  if (!ALLOWED_WAIVER_TYPES.has(waiverType)) {
    const err = new Error(`Unsupported waiverType "${waiverType}"`);
    err.status = 400;
    err.code = 'INVALID_WAIVER_TYPE';
    throw err;
  }
  const justification = String(input.justification || '').trim();
  if (justification.length < 10) {
    const err = new Error('justification must be at least 10 characters');
    err.status = 400;
    err.code = 'INVALID_WAIVER_JUSTIFICATION';
    throw err;
  }
  const ttlDays = Math.min(Math.max(Number(input.ttlDays || 30), 1), 90);
  const expiresAt = new Date(Date.now() + ttlDays * 86400 * 1000).toISOString();
  const waiver = {
    id: generateId('wvr'),
    caspId: casp.id,
    memberState: casp.memberState,
    waiverType,
    justification,
    ttlDays,
    expiresAt,
    status: 'PENDING_APPROVAL',
    requestedBy: actor.id,
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    certificate: null,
  };
  state.waivers.push(waiver);
  appendAudit(state, 'WAIVER_REQUESTED', actor, { waiverId: waiver.id, caspId: casp.id, waiverType });
  return waiver;
}

function approveWaiver(state, waiverId, actor) {
  const waiver = assertFound(state.waivers.find((w) => w.id === waiverId), `Waiver ${waiverId}`, 'WAIVER_NOT_FOUND');
  assertMemberStateAccess(actor, waiver.memberState);

  if (waiver.requestedBy === actor.id) {
    const err = new Error('Dual-control violation: Waiver requester cannot self-approve MCAV1 certificate');
    err.status = 409;
    err.code = 'DUAL_CONTROL_SELF_APPROVAL_BLOCKED';
    throw err;
  }
  if (waiver.status === 'APPROVED') {
    return { waiver, certificate: waiver.certificate };
  }
  const issued = issueCertificate(state, 'MCAV1', {
    waiverId: waiver.id,
    caspId: waiver.caspId,
    waiverType: waiver.waiverType,
    expiresAt: waiver.expiresAt,
    requestedBy: waiver.requestedBy,
    approvedBy: actor.id,
  });
  waiver.status = 'APPROVED';
  waiver.approvedBy = actor.id;
  waiver.approvedAt = new Date().toISOString();
  waiver.certificate = issued.certificate;
  appendAudit(state, 'WAIVER_APPROVED_MCAV1', actor, { waiverId: waiver.id, kid: issued.kid });
  return { waiver, certificate: issued.certificate, payload: issued.payload };
}

function setSupervisoryFreeze(state, active, reason, actor) {
  state.governance.supervisoryFreeze = Boolean(active);
  state.governance.freezeReason = active ? String(reason || 'ESMA / NCA Supervisory Market Freeze') : null;
  state.governance.frozenAt = active ? new Date().toISOString() : null;
  state.governance.frozenBy = active ? actor.id : null;
  appendAudit(state, active ? 'SUPERVISORY_FREEZE_ENABLED' : 'SUPERVISORY_FREEZE_RELEASED', actor, {
    reason: state.governance.freezeReason,
  });
  return { ...state.governance };
}

function evaluateCaspMicaGate(state, caspId) {
  const casp = assertFound(state.casps.find((c) => c.id === caspId), `CASP ${caspId}`, 'CASP_NOT_FOUND');
  const blockers = [];

  if (state.governance.supervisoryFreeze) {
    blockers.push(`GLOBAL_SUPERVISORY_FREEZE: ${state.governance.freezeReason || 'ESMA / NCA Freeze Active'}`);
  }
  if (casp.authorizationStatus !== 'AUTHORIZED') {
    blockers.push(`CASP_NOT_AUTHORIZED: Current status is ${casp.authorizationStatus}`);
  }
  if (!casp.prudential.prudentialCompliant) {
    blockers.push(`ART67_OWN_FUNDS_SHORTFALL: Shortfall of ${casp.prudential.shortfallEurCents} EUR cents`);
  }
  if (!casp.clientAssetSegregationVerified) {
    blockers.push('ART70_CLIENT_ASSET_SEGREGATION_UNVERIFIED');
  }

  const caspReserves = state.reserves.filter((r) => r.caspId === casp.id);
  for (const r of caspReserves) {
    if (!r.evaluation.compliant) {
      blockers.push(`RESERVE_${r.tokenSymbol}_BREACH: ${r.evaluation.blockers.join(' | ')}`);
    }
    if (r.attestationStatus !== 'ATTESTED') {
      blockers.push(`RESERVE_${r.tokenSymbol}_UNATTESTED`);
    }
  }

  const caspWhitepapers = state.whitepapers.filter((w) => w.caspId === casp.id);
  for (const w of caspWhitepapers) {
    if (w.status !== 'APPROVED' || !w.validation.esmaConformant) {
      blockers.push(`WHITEPAPER_${w.tokenSymbol}_NOT_APPROVED`);
    }
  }

  const caspTransfers = state.transfers.filter((t) => t.caspId === casp.id);
  const blockedTx = caspTransfers.filter((t) => !t.evaluation.tfrCompliant);
  if (blockedTx.length > 0) {
    blockers.push(`EU_TFR_UNRESOLVED_HOLDS: ${blockedTx.length} transfer(s) blocked/on hold`);
  }

  const decision = state.governance.supervisoryFreeze
    ? 'FROZEN'
    : blockers.length === 0
      ? 'PASS'
      : 'FAIL';

  return {
    caspId: casp.id,
    legalName: casp.legalName,
    lei: casp.lei,
    memberState: casp.memberState,
    prudentialClass: casp.prudential.prudentialClass,
    decision,
    supervisoryFreeze: state.governance.supervisoryFreeze,
    reservesCount: caspReserves.length,
    whitepapersCount: caspWhitepapers.length,
    transfersCount: caspTransfers.length,
    blockers,
    evaluatedAt: new Date().toISOString(),
  };
}

function runPostureRadar(state, actor) {
  const now = Date.now();
  if (state.governance.lastRadarRunAt) {
    const elapsed = now - Date.parse(state.governance.lastRadarRunAt);
    if (elapsed < RADAR_COOLDOWN_MS) {
      const remainingSec = Math.ceil((RADAR_COOLDOWN_MS - elapsed) / 1000);
      const err = new Error(`Posture Radar 24h cooldown active (${remainingSec}s remaining)`);
      err.status = 429;
      err.code = 'RADAR_COOLDOWN_ACTIVE';
      err.retryAfterSeconds = remainingSec;
      throw err;
    }
  }
  const gates = state.casps.map((c) => evaluateCaspMicaGate(state, c.id));
  const passingCount = gates.filter((g) => g.decision === 'PASS').length;
  const totalCount = gates.length;
  const scorePct = totalCount > 0 ? Math.round((passingCount / totalCount) * 100) : 100;

  let totalReserveEurCents = 0n;
  let totalSupplyEurCents = 0n;
  for (const r of state.reserves) {
    totalReserveEurCents += toBigInt(r.evaluation.eligibleReserveEurCents, 0n);
    totalSupplyEurCents += toBigInt(r.evaluation.circulatingSupplyEurCents, 0n);
  }
  const issued = issueCertificate(state, 'MCAP1', {
    totalCasps: totalCount,
    passingCasps: passingCount,
    postureScorePct: scorePct,
    totalReserveEurCents: totalReserveEurCents.toString(),
    totalSupplyEurCents: totalSupplyEurCents.toString(),
    supervisoryFreeze: state.governance.supervisoryFreeze,
    runBy: actor.id,
  });
  const entry = {
    id: generateId('rad'),
    runAt: new Date(now).toISOString(),
    runBy: actor.id,
    totalCasps: totalCount,
    passingCasps: passingCount,
    postureScorePct: scorePct,
    certificate: issued.certificate,
  };
  state.governance.lastRadarRunAt = entry.runAt;
  state.governance.radarHistory.push(entry);
  if (state.governance.radarHistory.length > 50) {
    state.governance.radarHistory = state.governance.radarHistory.slice(-50);
  }
  appendAudit(state, 'POSTURE_RADAR_EXECUTED_MCAP1', actor, {
    radarId: entry.id,
    passingCasps: passingCount,
    totalCasps: totalCount,
  });
  return { ...entry, gates, payload: issued.payload };
}

function createPortalInvite(state, input, actor) {
  const casp = assertFound(state.casps.find((c) => c.id === input.caspId), `CASP ${input.caspId}`, 'CASP_NOT_FOUND');
  assertMemberStateAccess(actor, casp.memberState);

  const portalRole = String(input.portalRole || 'NCA_SUPERVISOR').toUpperCase();
  if (!['NCA_SUPERVISOR', 'RESERVE_AUDITOR', 'COUNTERPARTY_CASP'].includes(portalRole)) {
    const err = new Error('portalRole must be NCA_SUPERVISOR, RESERVE_AUDITOR, or COUNTERPARTY_CASP');
    err.status = 400;
    err.code = 'INVALID_PORTAL_ROLE';
    throw err;
  }
  const recipientName = String(input.recipientName || '').trim();
  const pin = String(input.pin || '').trim();
  if (!recipientName || pin.length < 6) {
    const err = new Error('recipientName and PIN (min 6 chars) are required');
    err.status = 400;
    err.code = 'INVALID_PORTAL_INVITE';
    throw err;
  }
  const invite = {
    id: generateId('inv'),
    caspId: casp.id,
    memberState: casp.memberState,
    portalRole,
    recipientName,
    organization: String(input.organization || 'External Authority').trim(),
    pinHash: hashPin(pin),
    status: 'ACTIVE',
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
    revokedAt: null,
  };
  state.portalInvites.push(invite);
  appendAudit(state, 'PORTAL_INVITE_CREATED', actor, {
    inviteId: invite.id,
    caspId: casp.id,
    portalRole,
  });
  return {
    id: invite.id,
    caspId: invite.caspId,
    memberState: invite.memberState,
    portalRole: invite.portalRole,
    recipientName: invite.recipientName,
    organization: invite.organization,
    status: invite.status,
    createdAt: invite.createdAt,
  };
}

function authenticatePortalInvite(state, inviteId, pin) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite || invite.status !== 'ACTIVE') {
    const err = new Error('Portal invite not found or revoked');
    err.status = 401;
    err.code = 'PORTAL_INVITE_INVALID';
    throw err;
  }
  if (!verifyPin(pin, invite.pinHash)) {
    const err = new Error('Invalid portal PIN');
    err.status = 401;
    err.code = 'INVALID_PORTAL_PIN';
    throw err;
  }
  const issued = issuePortalToken(state, {
    inviteId: invite.id,
    caspId: invite.caspId,
    memberState: invite.memberState,
    portalRole: invite.portalRole,
    recipientName: invite.recipientName,
  });
  appendAudit(
    state,
    'PORTAL_LOGIN_SUCCESS',
    { id: invite.id, role: invite.portalRole, memberStateScope: invite.memberState },
    { inviteId: invite.id, caspId: invite.caspId, jti: issued.jti }
  );
  return {
    token: issued.token,
    jti: issued.jti,
    caspId: invite.caspId,
    portalRole: invite.portalRole,
    recipientName: invite.recipientName,
    organization: invite.organization,
  };
}

function revokePortalTokenOrInvite(state, input, actor) {
  const sec = ensureSigningKeys(state);
  if (input.jti) {
    if (!sec.revokedPortalJtis.includes(input.jti)) {
      sec.revokedPortalJtis.push(String(input.jti));
    }
  }
  if (input.inviteId) {
    const inv = (state.portalInvites || []).find((i) => i.id === input.inviteId);
    if (inv) {
      assertMemberStateAccess(actor, inv.memberState);
      inv.status = 'REVOKED';
      inv.revokedAt = new Date().toISOString();
    }
  }
  appendAudit(state, 'PORTAL_ACCESS_REVOKED', actor, {
    inviteId: input.inviteId || null,
    jti: input.jti || null,
  });
  return { revoked: true, inviteId: input.inviteId || null, jti: input.jti || null };
}

function getPortalWorkspace(state, portalPayload, requestedCaspId) {
  if (requestedCaspId && requestedCaspId !== portalPayload.caspId) {
    const err = new Error('Cross-CASP data access forbidden in zero-leakage external portal');
    err.status = 403;
    err.code = 'PORTAL_SCOPE_VIOLATION';
    throw err;
  }
  const casp = assertFound(state.casps.find((c) => c.id === portalPayload.caspId), 'CASP', 'CASP_NOT_FOUND');
  const gate = evaluateCaspMicaGate(state, casp.id);
  const reserves = state.reserves
    .filter((r) => r.caspId === casp.id)
    .map((r) => ({
      id: r.id,
      tokenSymbol: r.tokenSymbol,
      tokenName: r.tokenName,
      dti: r.dti,
      tokenType: r.tokenType,
      referenceCurrency: r.referenceCurrency,
      circulatingSupplyEurCents: r.circulatingSupplyEurCents,
      backingRatioBps: r.evaluation.backingRatioBps,
      cashRatioBps: r.evaluation.cashRatioBps,
      requiredCashFloorBps: r.evaluation.requiredCashFloorBps,
      compliant: r.evaluation.compliant,
      attestationStatus: r.attestationStatus,
      certificate: r.certificate,
    }));
  const whitepapers = state.whitepapers
    .filter((w) => w.caspId === casp.id)
    .map((w) => ({
      id: w.id,
      title: w.title,
      tokenSymbol: w.tokenSymbol,
      category: w.category,
      dti: w.dti,
      status: w.status,
      completenessPct: w.validation.completenessPct,
      certificate: w.certificate,
    }));
  const transfers = portalPayload.portalRole === 'COUNTERPARTY_CASP' || portalPayload.portalRole === 'NCA_SUPERVISOR'
    ? state.transfers
        .filter((t) => t.caspId === casp.id)
        .map((t) => ({
          id: t.id,
          assetSymbol: t.assetSymbol,
          direction: t.direction,
          counterpartyType: t.counterpartyType,
          amountEurCents: t.amountEurCents,
          decision: t.evaluation.decision,
          status: t.status,
          certificate: t.certificate,
        }))
    : [];

  return {
    portalRole: portalPayload.portalRole,
    recipientName: portalPayload.recipientName,
    casp: {
      id: casp.id,
      legalName: casp.legalName,
      lei: casp.lei,
      memberState: casp.memberState,
      ncaName: casp.ncaName,
      authorizationNumber: casp.authorizationNumber,
      authorizationStatus: casp.authorizationStatus,
      prudentialClass: casp.prudential.prudentialClass,
      prudentialCompliant: casp.prudential.prudentialCompliant,
      certificate: casp.certificate,
    },
    gate,
    reserves,
    whitepapers,
    transfers,
  };
}

function getOverview(state, actor) {
  const casps = state.casps.filter((c) => canAccessMemberState(actor, c.memberState));
  const gates = casps.map((c) => evaluateCaspMicaGate(state, c.id));
  const reserves = state.reserves.filter((r) => canAccessMemberState(actor, r.memberState));
  const whitepapers = state.whitepapers.filter((w) => canAccessMemberState(actor, w.memberState));
  const transfers = state.transfers.filter((t) => canAccessMemberState(actor, t.memberState));

  let totalReserveEurCents = 0n;
  let totalSupplyEurCents = 0n;
  for (const r of reserves) {
    totalReserveEurCents += toBigInt(r.evaluation.eligibleReserveEurCents, 0n);
    totalSupplyEurCents += toBigInt(r.evaluation.circulatingSupplyEurCents, 0n);
  }
  let maxFineExposureEurCents = 0n;
  for (const c of casps) {
    const f = toBigInt(c.prudential.maxElevatedFineEurCents, 0n);
    if (f > maxFineExposureEurCents) maxFineExposureEurCents = f;
  }

  return {
    product: 'MiCAForge',
    regulation: 'EU 2023/1114 (MiCA) & EU 2023/1113 (TFR)',
    supervisoryFreeze: state.governance.supervisoryFreeze,
    freezeReason: state.governance.freezeReason,
    lastRadarRunAt: state.governance.lastRadarRunAt,
    kpis: {
      totalCasps: casps.length,
      passingCasps: gates.filter((g) => g.decision === 'PASS').length,
      totalReserves: reserves.length,
      compliantReserves: reserves.filter((r) => r.evaluation.compliant).length,
      totalReserveEurCents: totalReserveEurCents.toString(),
      totalSupplyEurCents: totalSupplyEurCents.toString(),
      approvedWhitepapers: whitepapers.filter((w) => w.status === 'APPROVED').length,
      totalWhitepapers: whitepapers.length,
      tfrReleased: transfers.filter((t) => t.evaluation.tfrCompliant).length,
      tfrHeldOrBlocked: transfers.filter((t) => !t.evaluation.tfrCompliant).length,
      maxFineExposureEurCents: maxFineExposureEurCents.toString(),
    },
    gates,
  };
}

function getPublicPosture(state) {
  const gates = state.casps.map((c) => evaluateCaspMicaGate(state, c.id));
  const passing = gates.filter((g) => g.decision === 'PASS').length;
  const total = gates.length;
  const latestRadar =
    state.governance.radarHistory.length > 0
      ? state.governance.radarHistory[state.governance.radarHistory.length - 1]
      : null;
  return {
    product: 'MiCAForge',
    regulation: 'EU 2023/1114 (MiCA) · EU 2023/1113 (TFR)',
    supervisoryFreeze: state.governance.supervisoryFreeze,
    totalCasps: total,
    passingCasps: passing,
    postureScorePct: total > 0 ? Math.round((passing / total) * 100) : 100,
    compliantReserves: state.reserves.filter((r) => r.evaluation.compliant).length,
    totalReserves: state.reserves.length,
    latestRadarAt: latestRadar ? latestRadar.runAt : null,
    latestRadarCertificate: latestRadar ? latestRadar.certificate : null,
  };
}

module.exports = {
  RADAR_COOLDOWN_MS,
  registerCasp,
  updateCaspPrudential,
  certifyCaspAuthorization,
  createTokenReserve,
  updateTokenReserve,
  attestTokenReserve,
  createWhitepaper,
  approveWhitepaper,
  createTravelRuleTransfer,
  verifyTransferSelfHostedProof,
  requestWaiver,
  approveWaiver,
  setSupervisoryFreeze,
  evaluateCaspMicaGate,
  runPostureRadar,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalTokenOrInvite,
  getPortalWorkspace,
  getOverview,
  getPublicPosture,
};
