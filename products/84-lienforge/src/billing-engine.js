'use strict';

const {
  randomId,
  toBigIntInt,
  divRoundHalfUp,
  actorLabel,
  actorIdentity,
  signCertificate,
  appendAudit,
} = require('./security');
const {
  STATUTORY_WAIVER_TYPES,
  getStateStatute,
  calculateStatutoryDeadlines,
  lintSubcontractCompliance,
  getStatutoryFormCode,
} = require('./statute-engine');

const VALID_ROLES = new Set(['TIER1_SUB', 'TIER2_SUB', 'SUPPLIER']);

function createProject(state, actor, input) {
  if (!Array.isArray(state.projects)) state.projects = [];
  const projectCode = String(input.projectCode || '').trim().toUpperCase();
  if (!projectCode) {
    const err = new Error('projectCode is required');
    err.status = 400;
    err.code = 'MISSING_PROJECT_CODE';
    throw err;
  }
  if (state.projects.some((p) => p.projectCode === projectCode)) {
    const err = new Error(`Project already exists: ${projectCode}`);
    err.status = 409;
    err.code = 'DUPLICATE_PROJECT_CODE';
    throw err;
  }

  const rule = getStateStatute(input.stateCode);
  const contractSumCents = toBigIntInt(input.contractSumCents, 'contractSumCents');
  const defaultRetainageBps = Number(input.defaultRetainageBps ?? Math.min(1000, rule.maxRetainageBps));
  if (!Number.isInteger(defaultRetainageBps) || defaultRetainageBps < 0 || defaultRetainageBps > rule.maxRetainageBps) {
    const err = new Error(`defaultRetainageBps (${defaultRetainageBps}) exceeds ${rule.stateCode} statutory cap (${rule.maxRetainageBps} bps)`);
    err.status = 409;
    err.code = 'RETAINAGE_EXCEEDS_STATUTORY_CAP';
    throw err;
  }

  const project = {
    id: input.id || randomId('prj'),
    projectCode,
    name: String(input.name || 'Commercial Construction Project').trim(),
    stateCode: rule.stateCode,
    ownerName: String(input.ownerName || 'Property Owner LLC').trim(),
    lenderName: String(input.lenderName || 'Construction Bank N.A.').trim(),
    generalContractor: String(input.generalContractor || 'Apex General Contractors Inc.').trim(),
    siteAddress: String(input.siteAddress || '').trim(),
    contractSumCents: contractSumCents.toString(),
    defaultRetainageBps,
    startDate: input.startDate || new Date().toISOString().slice(0, 10),
    noticeOfCompletionDate: input.noticeOfCompletionDate || null,
    status: 'ACTIVE',
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.projects.push(project);
  appendAudit(state, {
    action: 'project.created',
    actor,
    stateCode: project.stateCode,
    targetId: project.id,
    details: { projectCode: project.projectCode, stateCode: project.stateCode, contractSumCents: project.contractSumCents },
  });
  return project;
}

function registerSubcontract(state, actor, input) {
  if (!Array.isArray(state.subcontracts)) state.subcontracts = [];
  const project = (state.projects || []).find((p) => p.id === input.projectId);
  if (!project) {
    const err = new Error('Project not found');
    err.status = 404;
    err.code = 'PROJECT_NOT_FOUND';
    throw err;
  }

  const role = String(input.role || 'TIER1_SUB').trim().toUpperCase();
  if (!VALID_ROLES.has(role)) {
    const err = new Error(`Invalid subcontractor role: ${role}`);
    err.status = 400;
    err.code = 'INVALID_SUBCONTRACT_ROLE';
    throw err;
  }

  const parentSubcontractId = input.parentSubcontractId || null;
  if ((role === 'TIER2_SUB' || role === 'SUPPLIER') && parentSubcontractId) {
    const parent = state.subcontracts.find((s) => s.id === parentSubcontractId && s.projectId === project.id);
    if (!parent) {
      const err = new Error('Parent Tier-1 subcontract not found on project');
      err.status = 404;
      err.code = 'PARENT_SUBCONTRACT_NOT_FOUND';
      throw err;
    }
  }

  const retainageBps = Number(input.retainageBps ?? project.defaultRetainageBps);
  const lint = lintSubcontractCompliance({
    stateCode: project.stateCode,
    retainageBps,
    waiveLienRightsInAdvance: Boolean(input.waiveLienRightsInAdvance),
    useCustomNonStatutoryWaiver: Boolean(input.useCustomNonStatutoryWaiver),
    requireSwornStatement: input.requireSwornStatement,
    skipNotarization: Boolean(input.skipNotarization),
  });
  if (!lint.passed) {
    const err = new Error(`Subcontract failed statutory compliance lint: ${lint.violations.map((v) => v.code).join(', ')}`);
    err.status = 409;
    err.code = 'SUBCONTRACT_LINT_BLOCKED';
    err.details = lint;
    throw err;
  }

  const subcontractCode = String(input.subcontractCode || '').trim().toUpperCase() || randomId('SC').toUpperCase();
  if (state.subcontracts.some((s) => s.projectId === project.id && s.subcontractCode === subcontractCode)) {
    const err = new Error(`Duplicate subcontractCode on project: ${subcontractCode}`);
    err.status = 409;
    err.code = 'DUPLICATE_SUBCONTRACT_CODE';
    throw err;
  }

  const contractSumCents = toBigIntInt(input.contractSumCents, 'contractSumCents');
  const approvedChangeOrdersCents = toBigIntInt(input.approvedChangeOrdersCents ?? 0, 'approvedChangeOrdersCents', { allowNegative: true });
  const rule = getStateStatute(project.stateCode);

  const subcontract = {
    id: input.id || randomId('sub'),
    projectId: project.id,
    stateCode: project.stateCode,
    subcontractCode,
    vendorName: String(input.vendorName || 'Trade Subcontractor LLC').trim(),
    vendorEmail: String(input.vendorEmail || '').trim(),
    tradeScope: String(input.tradeScope || 'General Trade Work').trim(),
    role,
    parentSubcontractId,
    contractSumCents: contractSumCents.toString(),
    approvedChangeOrdersCents: approvedChangeOrdersCents.toString(),
    retainageBps,
    requireSwornStatement: rule.swornStatementRequired || Boolean(input.requireSwornStatement),
    firstFurnishingDate: input.firstFurnishingDate || project.startDate,
    lastFurnishingDate: input.lastFurnishingDate || null,
    status: 'ACTIVE',
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.subcontracts.push(subcontract);
  appendAudit(state, {
    action: 'subcontract.registered',
    actor,
    stateCode: subcontract.stateCode,
    targetId: subcontract.id,
    details: {
      projectId: project.id,
      subcontractCode,
      vendorName: subcontract.vendorName,
      role,
      parentSubcontractId,
      contractSumCents: subcontract.contractSumCents,
    },
  });
  return subcontract;
}

function issuePreliminaryNotice(state, actor, input) {
  if (!Array.isArray(state.notices)) state.notices = [];
  const sub = (state.subcontracts || []).find((s) => s.id === input.subcontractId);
  if (!sub) {
    const err = new Error('Subcontract not found');
    err.status = 404;
    err.code = 'SUBCONTRACT_NOT_FOUND';
    throw err;
  }
  const project = (state.projects || []).find((p) => p.id === sub.projectId);
  const rule = getStateStatute(sub.stateCode);

  const deliveryMethod = String(input.deliveryMethod || 'CERTIFIED_MAIL_RRR').trim().toUpperCase();
  if (rule.ntoCertifiedMailRequired && deliveryMethod !== 'CERTIFIED_MAIL_RRR' && deliveryMethod !== 'REGISTERED_MAIL') {
    const err = new Error(`${rule.name} (${rule.citation}) requires Certified Mail Return Receipt Requested or Registered Mail for Preliminary Notice/NTO.`);
    err.status = 422;
    err.code = 'CERTIFIED_MAIL_REQUIRED';
    throw err;
  }

  const estimatedValueCents = toBigIntInt(input.estimatedValueCents ?? sub.contractSumCents, 'estimatedValueCents');
  const deadlines = calculateStatutoryDeadlines({
    stateCode: sub.stateCode,
    role: sub.role,
    firstFurnishingDate: sub.firstFurnishingDate,
    lastFurnishingDate: sub.lastFurnishingDate,
    noticeOfCompletionDate: project?.noticeOfCompletionDate || null,
    asOfDate: input.servedDate || new Date().toISOString().slice(0, 10),
  });

  const servedDate = input.servedDate || new Date().toISOString().slice(0, 10);
  const timely = !deadlines.ntoDueDate || Date.parse(`${servedDate}T00:00:00Z`) <= Date.parse(`${deadlines.ntoDueDate}T23:59:59Z`);

  const notice = {
    id: input.id || randomId('nto'),
    projectId: sub.projectId,
    subcontractId: sub.id,
    stateCode: sub.stateCode,
    vendorName: sub.vendorName,
    deliveryMethod,
    trackingNumber: String(input.trackingNumber || `USPS-${randomId('TRK').toUpperCase()}`).trim(),
    servedDate,
    ntoDueDate: deadlines.ntoDueDate,
    timely,
    estimatedValueCents: estimatedValueCents.toString(),
    azToleranceCapCents: rule.estimateToleranceBps
      ? divRoundHalfUp(estimatedValueCents * BigInt(rule.estimateToleranceBps), 10000n).toString()
      : null,
    status: 'SERVED_PENDING_CERTIFICATION',
    issuedBy: actorLabel(actor),
    issuedById: actorIdentity(actor),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
    createdAt: new Date().toISOString(),
  };

  state.notices.push(notice);
  appendAudit(state, {
    action: 'notice.issued',
    actor,
    stateCode: notice.stateCode,
    targetId: notice.id,
    details: { subcontractId: sub.id, deliveryMethod, trackingNumber: notice.trackingNumber, timely },
  });
  return notice;
}

function certifyPreliminaryNotice(state, actor, noticeId) {
  const notice = (state.notices || []).find((n) => n.id === noticeId);
  if (!notice) {
    const err = new Error('Preliminary notice not found');
    err.status = 404;
    err.code = 'NOTICE_NOT_FOUND';
    throw err;
  }
  if (notice.status === 'CERTIFIED') {
    const err = new Error('Preliminary notice is already certified');
    err.status = 409;
    err.code = 'NOTICE_ALREADY_CERTIFIED';
    throw err;
  }
  if (notice.issuedById && notice.issuedById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: notice issuer cannot self-certify NTO');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const cert = signCertificate(state, 'LFNW1', {
    noticeId: notice.id,
    projectId: notice.projectId,
    subcontractId: notice.subcontractId,
    stateCode: notice.stateCode,
    trackingNumber: notice.trackingNumber,
    servedDate: notice.servedDate,
    timely: notice.timely,
    estimatedValueCents: notice.estimatedValueCents,
    certifiedBy: actorLabel(actor),
  });

  notice.status = 'CERTIFIED';
  notice.certifiedBy = actorLabel(actor);
  notice.certifiedAt = new Date().toISOString();
  notice.certificate = cert;

  appendAudit(state, {
    action: 'notice.certified',
    actor,
    stateCode: notice.stateCode,
    targetId: notice.id,
    details: { kid: cert.kid, trackingNumber: notice.trackingNumber, timely: notice.timely },
  });
  return notice;
}

function submitPayApplication(state, actor, input) {
  if (!Array.isArray(state.payApps)) state.payApps = [];
  const sub = (state.subcontracts || []).find((s) => s.id === input.subcontractId);
  if (!sub) {
    const err = new Error('Subcontract not found');
    err.status = 404;
    err.code = 'SUBCONTRACT_NOT_FOUND';
    throw err;
  }
  const rule = getStateStatute(sub.stateCode);
  const drawNumber = Number(input.drawNumber);
  if (!Number.isInteger(drawNumber) || drawNumber < 1) {
    const err = new Error('drawNumber must be a positive integer');
    err.status = 400;
    err.code = 'INVALID_DRAW_NUMBER';
    throw err;
  }
  if (state.payApps.some((pa) => pa.subcontractId === sub.id && pa.drawNumber === drawNumber)) {
    const err = new Error(`Pay application already exists for draw #${drawNumber}`);
    err.status = 409;
    err.code = 'DUPLICATE_PAY_APP';
    throw err;
  }

  // Check if draw is already locked
  const existingDraw = (state.draws || []).find((d) => d.projectId === sub.projectId && d.drawNumber === drawNumber);
  if (existingDraw && existingDraw.status === 'CERTIFIED_LOCKED') {
    const err = new Error(`Draw #${drawNumber} is certified and locked`);
    err.status = 423;
    err.code = 'DRAW_LOCKED';
    throw err;
  }

  if ((rule.swornStatementRequired || sub.requireSwornStatement) && !String(input.swornStatementRef || '').trim()) {
    const err = new Error(`${rule.name} (${rule.citation}) requires a Sworn Contractor Statement reference before pay application approval.`);
    err.status = 422;
    err.code = 'SWORN_STATEMENT_REQUIRED';
    throw err;
  }

  const priorApps = state.payApps
    .filter((pa) => pa.subcontractId === sub.id && pa.drawNumber < drawNumber)
    .sort((a, b) => a.drawNumber - b.drawNumber);
  const latestPrior = priorApps[priorApps.length - 1] || null;

  const scheduledValueCents = BigInt(sub.contractSumCents) + BigInt(sub.approvedChangeOrdersCents);
  const workCompletedPrevCents = input.workCompletedPrevCents !== undefined
    ? toBigIntInt(input.workCompletedPrevCents, 'workCompletedPrevCents')
    : latestPrior
      ? BigInt(latestPrior.totalCompletedAndStoredCents)
      : 0n;
  const workCompletedThisPeriodCents = toBigIntInt(input.workCompletedThisPeriodCents ?? 0, 'workCompletedThisPeriodCents');
  const storedMaterialsCents = toBigIntInt(input.storedMaterialsCents ?? 0, 'storedMaterialsCents');
  const totalCompletedAndStoredCents = workCompletedPrevCents + workCompletedThisPeriodCents + storedMaterialsCents;

  if (totalCompletedAndStoredCents > scheduledValueCents) {
    const err = new Error(
      `AIA G702 over-billing blocked: total completed & stored (${totalCompletedAndStoredCents}) exceeds scheduled contract sum (${scheduledValueCents})`
    );
    err.status = 422;
    err.code = 'OVER_BILLING_EXCEEDS_CONTRACT_SUM';
    throw err;
  }

  // Arizona 120% preliminary notice estimate tolerance warning/check
  let azEstimateExceeded = false;
  if (rule.estimateToleranceBps) {
    const subNotice = (state.notices || []).find((n) => n.subcontractId === sub.id);
    if (subNotice && subNotice.azToleranceCapCents && totalCompletedAndStoredCents > BigInt(subNotice.azToleranceCapCents)) {
      azEstimateExceeded = true;
    }
  }

  const isFinal = Boolean(input.isFinal);
  const effectiveRetainageBps = isFinal && input.releaseRetainage === true
    ? 0
    : Number(input.retainageBps ?? sub.retainageBps);
  if (!Number.isInteger(effectiveRetainageBps) || effectiveRetainageBps < 0 || effectiveRetainageBps > rule.maxRetainageBps) {
    const err = new Error(`retainageBps (${effectiveRetainageBps}) exceeds statutory cap (${rule.maxRetainageBps} bps)`);
    err.status = 422;
    err.code = 'RETAINAGE_EXCEEDS_STATUTORY_CAP';
    throw err;
  }

  const cumulativeRetainageCents = divRoundHalfUp(totalCompletedAndStoredCents * BigInt(effectiveRetainageBps), 10000n);
  const priorRetainageCents = latestPrior ? BigInt(latestPrior.cumulativeRetainageCents) : 0n;
  const retainageThisPeriodCents = cumulativeRetainageCents - priorRetainageCents;

  const totalEarnedLessRetainageCents = totalCompletedAndStoredCents - cumulativeRetainageCents;
  const previousPaymentsCents = latestPrior ? BigInt(latestPrior.totalEarnedLessRetainageCents) : 0n;
  const currentPaymentDueCents = totalEarnedLessRetainageCents - previousPaymentsCents;

  if (currentPaymentDueCents < 0n) {
    const err = new Error('Calculated currentPaymentDueCents cannot be negative');
    err.status = 422;
    err.code = 'NEGATIVE_PAYMENT_DUE';
    throw err;
  }

  const balanceToFinishCents = scheduledValueCents - totalCompletedAndStoredCents;
  const percentCompleteBps = scheduledValueCents > 0n
    ? Number(divRoundHalfUp(totalCompletedAndStoredCents * 10000n, scheduledValueCents))
    : 0;

  const payApp = {
    id: input.id || randomId('pa'),
    projectId: sub.projectId,
    subcontractId: sub.id,
    stateCode: sub.stateCode,
    vendorName: sub.vendorName,
    role: sub.role,
    parentSubcontractId: sub.parentSubcontractId,
    drawNumber,
    throughDate: input.throughDate || new Date().toISOString().slice(0, 10),
    isFinal,
    swornStatementRef: input.swornStatementRef ? String(input.swornStatementRef).trim() : null,
    scheduledValueCents: scheduledValueCents.toString(),
    workCompletedPrevCents: workCompletedPrevCents.toString(),
    workCompletedThisPeriodCents: workCompletedThisPeriodCents.toString(),
    storedMaterialsCents: storedMaterialsCents.toString(),
    totalCompletedAndStoredCents: totalCompletedAndStoredCents.toString(),
    retainageBps: effectiveRetainageBps,
    cumulativeRetainageCents: cumulativeRetainageCents.toString(),
    retainageThisPeriodCents: retainageThisPeriodCents.toString(),
    totalEarnedLessRetainageCents: totalEarnedLessRetainageCents.toString(),
    previousPaymentsCents: previousPaymentsCents.toString(),
    currentPaymentDueCents: currentPaymentDueCents.toString(),
    balanceToFinishCents: balanceToFinishCents.toString(),
    percentCompleteBps,
    azEstimateExceeded,
    paymentCleared: Boolean(input.paymentCleared),
    paymentClearanceRef: input.paymentClearanceRef ? String(input.paymentClearanceRef).trim() : null,
    paymentClearedAt: input.paymentCleared ? new Date().toISOString() : null,
    status: 'SUBMITTED',
    submittedBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.payApps.push(payApp);
  appendAudit(state, {
    action: 'payapp.submitted',
    actor,
    stateCode: payApp.stateCode,
    targetId: payApp.id,
    details: {
      projectId: sub.projectId,
      subcontractId: sub.id,
      drawNumber,
      currentPaymentDueCents: payApp.currentPaymentDueCents,
      retainageThisPeriodCents: payApp.retainageThisPeriodCents,
      azEstimateExceeded,
    },
  });
  return payApp;
}

function recordPayAppPaymentCleared(state, actor, payAppId, input) {
  const pa = (state.payApps || []).find((p) => p.id === payAppId);
  if (!pa) {
    const err = new Error('Pay application not found');
    err.status = 404;
    err.code = 'PAY_APP_NOT_FOUND';
    throw err;
  }
  const clearanceRef = String(input.paymentClearanceRef || '').trim();
  if (!clearanceRef) {
    const err = new Error('paymentClearanceRef (ACH trace / cleared check #) is required');
    err.status = 400;
    err.code = 'MISSING_CLEARANCE_REF';
    throw err;
  }
  pa.paymentCleared = true;
  pa.paymentClearanceRef = clearanceRef;
  pa.paymentClearedAt = new Date().toISOString();
  pa.status = 'PAID_CLEARED';

  appendAudit(state, {
    action: 'payapp.payment_cleared',
    actor,
    stateCode: pa.stateCode,
    targetId: pa.id,
    details: { clearanceRef, currentPaymentDueCents: pa.currentPaymentDueCents },
  });
  return pa;
}

function submitLienWaiver(state, actor, input, { fromPortal = false } = {}) {
  if (!Array.isArray(state.waivers)) state.waivers = [];
  const pa = (state.payApps || []).find((p) => p.id === input.payAppId);
  if (!pa) {
    const err = new Error('Pay application not found');
    err.status = 404;
    err.code = 'PAY_APP_NOT_FOUND';
    throw err;
  }
  const sub = (state.subcontracts || []).find((s) => s.id === pa.subcontractId);
  const rule = getStateStatute(pa.stateCode);

  const waiverType = String(input.waiverType || '').trim().toUpperCase();
  if (!STATUTORY_WAIVER_TYPES.includes(waiverType)) {
    const err = new Error(`Invalid waiverType: ${waiverType}`);
    err.status = 400;
    err.code = 'INVALID_WAIVER_TYPE';
    throw err;
  }

  const isUnconditional = waiverType.startsWith('UNCONDITIONAL_');
  if (isUnconditional && !pa.paymentCleared) {
    const err = new Error(
      `Statutory guard blocked ${waiverType}: cannot issue or accept an unconditional mechanics lien waiver before payment has cleared bank escrow.`
    );
    err.status = 409;
    err.code = 'UNCONDITIONAL_BEFORE_PAYMENT';
    throw err;
  }

  const expectedFormCode = getStatutoryFormCode(pa.stateCode, waiverType);
  const providedFormCode = String(input.formCode || expectedFormCode).trim().toUpperCase();
  if (rule.mandatoryStatutoryForms && providedFormCode !== expectedFormCode) {
    const err = new Error(
      `${rule.name} (${rule.citation}) requires exact statutory form ${expectedFormCode}; received ${providedFormCode}.`
    );
    err.status = 422;
    err.code = 'INVALID_STATUTORY_WAIVER_FORM';
    throw err;
  }

  if (rule.notarizationRequired && (!String(input.notaryCommissionId || '').trim() || !String(input.notarizedAt || '').trim())) {
    const err = new Error(`${rule.name} (${rule.citation}) requires notaryCommissionId and notarizedAt on statutory lien waivers.`);
    err.status = 422;
    err.code = 'NOTARIZATION_REQUIRED';
    throw err;
  }

  const waiverAmountCents = toBigIntInt(input.waiverAmountCents ?? pa.currentPaymentDueCents, 'waiverAmountCents');
  const expectedAmount = BigInt(pa.currentPaymentDueCents);
  if (waiverAmountCents !== expectedAmount) {
    const err = new Error(
      `Waiver amount (${waiverAmountCents} cents) does not match AIA G702 current payment due (${expectedAmount} cents).`
    );
    err.status = 422;
    err.code = 'WAIVER_AMOUNT_MISMATCH';
    throw err;
  }

  const signerName = String(input.signerName || sub?.vendorName || '').trim();
  if (!signerName) {
    const err = new Error('signerName is required');
    err.status = 400;
    err.code = 'MISSING_SIGNER_NAME';
    throw err;
  }

  const waiver = {
    id: input.id || randomId('wv'),
    projectId: pa.projectId,
    subcontractId: pa.subcontractId,
    payAppId: pa.id,
    drawNumber: pa.drawNumber,
    stateCode: pa.stateCode,
    vendorName: pa.vendorName,
    role: pa.role,
    parentSubcontractId: pa.parentSubcontractId,
    waiverType,
    formCode: providedFormCode,
    throughDate: input.throughDate || pa.throughDate,
    waiverAmountCents: waiverAmountCents.toString(),
    exceptionsNote: String(input.exceptionsNote || 'Retainage & pending change orders excluded per statute').trim(),
    signerName,
    signerTitle: String(input.signerTitle || 'Authorized Officer').trim(),
    notaryCommissionId: input.notaryCommissionId ? String(input.notaryCommissionId).trim() : null,
    notarizedAt: input.notarizedAt ? String(input.notarizedAt).trim() : null,
    paymentClearanceRef: isUnconditional ? pa.paymentClearanceRef : null,
    submittedViaPortal: Boolean(fromPortal),
    status: 'SUBMITTED_PENDING_APPROVAL',
    submittedBy: actorLabel(actor),
    submittedById: actorIdentity(actor),
    approvedBy: null,
    approvedAt: null,
    certificate: null,
    createdAt: new Date().toISOString(),
  };

  state.waivers.push(waiver);
  appendAudit(state, {
    action: fromPortal ? 'portal.waiver_submitted' : 'waiver.submitted',
    actor,
    stateCode: waiver.stateCode,
    targetId: waiver.id,
    details: {
      payAppId: pa.id,
      drawNumber: pa.drawNumber,
      waiverType,
      formCode: providedFormCode,
      waiverAmountCents: waiver.waiverAmountCents,
    },
  });
  return waiver;
}

function approveLienWaiver(state, actor, waiverId) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Lien waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status === 'APPROVED') {
    const err = new Error('Lien waiver is already approved');
    err.status = 409;
    err.code = 'WAIVER_ALREADY_APPROVED';
    throw err;
  }
  if (waiver.submittedById && waiver.submittedById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: waiver submitter cannot self-approve statutory lien waiver');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const pa = (state.payApps || []).find((p) => p.id === waiver.payAppId);
  if (waiver.waiverType.startsWith('UNCONDITIONAL_') && (!pa || !pa.paymentCleared)) {
    const err = new Error('Cannot approve unconditional waiver before payment clears');
    err.status = 409;
    err.code = 'UNCONDITIONAL_BEFORE_PAYMENT';
    throw err;
  }

  const cert = signCertificate(state, 'LFWV1', {
    waiverId: waiver.id,
    projectId: waiver.projectId,
    subcontractId: waiver.subcontractId,
    payAppId: waiver.payAppId,
    drawNumber: waiver.drawNumber,
    stateCode: waiver.stateCode,
    waiverType: waiver.waiverType,
    formCode: waiver.formCode,
    throughDate: waiver.throughDate,
    waiverAmountCents: waiver.waiverAmountCents,
    signerName: waiver.signerName,
    approvedBy: actorLabel(actor),
  });

  waiver.status = 'APPROVED';
  waiver.approvedBy = actorLabel(actor);
  waiver.approvedAt = new Date().toISOString();
  waiver.certificate = cert;

  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    stateCode: waiver.stateCode,
    targetId: waiver.id,
    details: { kid: cert.kid, waiverType: waiver.waiverType, formCode: waiver.formCode },
  });
  return waiver;
}

module.exports = {
  createProject,
  registerSubcontract,
  issuePreliminaryNotice,
  certifyPreliminaryNotice,
  submitPayApplication,
  recordPayAppPaymentCleared,
  submitLienWaiver,
  approveLienWaiver,
};
