'use strict';

const {
  randomId,
  toBigIntCents,
  actorLabel,
  actorIdentity,
  signCertificate,
  appendAudit,
} = require('./security');
const {
  VALID_NAUPA_CODES,
  resolveJurisdiction,
  evaluateItemDormancy,
} = require('./jurisdiction-engine');

function assertNotFrozen(state) {
  if (state.governance?.globalFreeze?.active) {
    const err = new Error(`Global state audit freeze is active: ${state.governance.globalFreeze.reason}`);
    err.status = 423;
    err.code = 'GLOBAL_FREEZE_ACTIVE';
    throw err;
  }
}

function registerPropertyItem(state, actor, input) {
  assertNotFrozen(state);
  if (!Array.isArray(state.items)) state.items = [];

  const externalRef = String(input.externalRef || '').trim().toUpperCase();
  if (!externalRef) {
    const err = new Error('externalRef is required');
    err.status = 400;
    err.code = 'MISSING_EXTERNAL_REF';
    throw err;
  }
  if (state.items.some((i) => i.externalRef === externalRef)) {
    const err = new Error(`Property item with externalRef ${externalRef} already exists`);
    err.status = 409;
    err.code = 'DUPLICATE_PROPERTY_ITEM';
    throw err;
  }

  const propertyType = String(input.propertyType || 'CK15').trim().toUpperCase();
  if (!VALID_NAUPA_CODES.has(propertyType)) {
    const err = new Error(`Unsupported NAUPA property type: ${propertyType}`);
    err.status = 400;
    err.code = 'INVALID_NAUPA_CODE';
    throw err;
  }

  const amountBig = toBigIntCents(input.amountCents, 'amountCents');
  if (amountBig <= 0n) {
    const err = new Error('amountCents must be positive');
    err.status = 400;
    err.code = 'INVALID_AMOUNT';
    throw err;
  }

  const ownerName = String(input.ownerName || 'UNKNOWN OWNER').trim();
  const originationDate = input.originationDate || new Date().toISOString();
  const lastActivityDate = input.lastActivityDate || originationDate;

  const draft = {
    id: input.id || randomId('prop'),
    externalRef,
    entityId: String(input.entityId || state.holder?.entityId || 'ent_meridian_us').trim(),
    propertyType,
    description: String(input.description || `${propertyType} Unclaimed Property`).trim(),
    amountCents: Number(amountBig),
    ownerId: String(input.ownerId || randomId('own')).trim(),
    ownerName,
    ownerEmail: input.ownerEmail ? String(input.ownerEmail).trim().toLowerCase() : null,
    ownerAddress: String(input.ownerAddress || '').trim(),
    ownerCity: String(input.ownerCity || '').trim(),
    ownerState: input.ownerState ? String(input.ownerState).trim().toUpperCase() : '',
    ownerZip: String(input.ownerZip || '').trim(),
    ownerCountry: String(input.ownerCountry || 'US').trim().toUpperCase(),
    ownerTinLast4: input.ownerTinLast4 ? String(input.ownerTinLast4).trim().slice(-4) : null,
    isB2bEntity: Boolean(input.isB2bEntity),
    hasActiveBusinessRelationship: Boolean(input.hasActiveBusinessRelationship),
    hasExpirationOrFees: Boolean(input.hasExpirationOrFees),
    transactionState: input.transactionState ? String(input.transactionState).trim().toUpperCase() : '',
    originationDate,
    lastActivityDate,
    status: 'OPEN',
    activityHistory: [
      {
        at: lastActivityDate,
        type: 'ORIGINATION',
        channel: 'LEDGER_INGEST',
        note: 'Initial unclaimed property obligation recorded',
        recordedBy: actorLabel(actor),
      },
    ],
    dueDiligence: null,
    remittanceFilingId: null,
    remittedAt: null,
    claimedAt: null,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  const evalRes = evaluateItemDormancy(state, draft);
  draft.reportingState = evalRes.reportingState;
  draft.priorityRule = evalRes.priorityRule;
  draft.dormancyDate = evalRes.dormancyDate;
  draft.filingDeadlineAt = evalRes.filingDeadlineAt;
  draft.cycleKey = evalRes.cycleKey;

  state.items.push(draft);
  appendAudit(state, {
    action: 'property.registered',
    actor,
    stateCode: draft.reportingState,
    targetId: draft.id,
    details: {
      externalRef: draft.externalRef,
      propertyType: draft.propertyType,
      amountCents: draft.amountCents,
      reportingState: draft.reportingState,
      priorityRule: draft.priorityRule,
      computedStatus: evalRes.computedStatus,
    },
  });

  return { ...draft, evaluation: evalRes };
}

function recordOwnerActivity(state, actor, itemId, input = {}) {
  assertNotFrozen(state);
  const item = (state.items || []).find((i) => i.id === itemId);
  if (!item) {
    const err = new Error('Property item not found');
    err.status = 404;
    err.code = 'PROPERTY_ITEM_NOT_FOUND';
    throw err;
  }
  if (item.status === 'REMITTED') {
    const err = new Error('Property has already been remitted to state treasury; owner must claim directly from state');
    err.status = 409;
    err.code = 'ALREADY_REMITTED';
    throw err;
  }

  const activityDate = input.activityDate || state.governance?.asOfDate || new Date().toISOString();
  const channel = String(input.channel || 'OWNER_PORTAL_LOGIN').toUpperCase();
  const note = String(input.note || 'Verified owner-initiated contact reset statutory dormancy clock').trim();

  item.lastActivityDate = activityDate;
  item.status = 'OWNER_REACTIVATED';
  if (!Array.isArray(item.activityHistory)) item.activityHistory = [];
  item.activityHistory.push({
    at: activityDate,
    type: 'OWNER_CONTACT_RESET',
    channel,
    note,
    recordedBy: actorLabel(actor),
  });

  const evalRes = evaluateItemDormancy(state, item);
  item.dormancyDate = evalRes.dormancyDate;
  item.filingDeadlineAt = evalRes.filingDeadlineAt;
  item.cycleKey = evalRes.cycleKey;

  appendAudit(state, {
    action: 'property.owner_reactivated',
    actor,
    stateCode: item.reportingState,
    targetId: item.id,
    details: { channel, newDormancyDate: item.dormancyDate, computedStatus: evalRes.computedStatus },
  });

  return { ...item, evaluation: evalRes };
}

function resolveOwnerClaim(state, actor, itemId, input = {}) {
  assertNotFrozen(state);
  const item = (state.items || []).find((i) => i.id === itemId);
  if (!item) {
    const err = new Error('Property item not found');
    err.status = 404;
    err.code = 'PROPERTY_ITEM_NOT_FOUND';
    throw err;
  }
  if (item.status === 'REMITTED') {
    const err = new Error('Cannot reissue directly — property already remitted to state');
    err.status = 409;
    err.code = 'ALREADY_REMITTED';
    throw err;
  }
  if (item.status === 'OWNER_CLAIMED') {
    const err = new Error('Property has already been claimed & reissued to owner');
    err.status = 409;
    err.code = 'ALREADY_CLAIMED';
    throw err;
  }

  item.status = 'OWNER_CLAIMED';
  item.claimedAt = new Date().toISOString();
  item.claimMethod = String(input.payoutMethod || 'ACH_REISSUE').toUpperCase();
  item.claimReference = String(input.payoutReference || randomId('reiss')).trim();
  item.activityHistory.push({
    at: item.claimedAt,
    type: 'OWNER_REISSUE_SETTLED',
    channel: item.claimMethod,
    note: String(input.note || 'Verified owner reclaimed funds prior to escheatment'),
    recordedBy: actorLabel(actor),
  });

  appendAudit(state, {
    action: 'property.owner_claimed',
    actor,
    stateCode: item.reportingState,
    targetId: item.id,
    details: { amountCents: item.amountCents, payoutMethod: item.claimMethod, payoutReference: item.claimReference },
  });

  return { ...item, evaluation: evaluateItemDormancy(state, item) };
}

function dispatchDueDiligence(state, actor, itemId, input = {}) {
  assertNotFrozen(state);
  const item = (state.items || []).find((i) => i.id === itemId);
  if (!item) {
    const err = new Error('Property item not found');
    err.status = 404;
    err.code = 'PROPERTY_ITEM_NOT_FOUND';
    throw err;
  }
  if (item.status === 'REMITTED' || item.status === 'OWNER_CLAIMED') {
    const err = new Error(`Cannot send due diligence for item in status ${item.status}`);
    err.status = 409;
    err.code = 'ITEM_NOT_ELIGIBLE_FOR_DD';
    throw err;
  }

  const evalRes = evaluateItemDormancy(state, item);
  if (evalRes.exempt) {
    const err = new Error(`Item is statutorily exempt (${evalRes.exemptionCode})`);
    err.status = 409;
    err.code = 'ITEM_STATUTORILY_EXEMPT';
    throw err;
  }

  const mailClass = String(input.mailClass || 'FIRST_CLASS_MAIL').toUpperCase();
  if (evalRes.ddCertifiedRequired && mailClass !== 'CERTIFIED_MAIL_RRR') {
    const err = new Error(
      `${evalRes.reportingState} statute requires CERTIFIED_MAIL_RRR for amounts >= ${evalRes.ddCertifiedThresholdCents} cents (item is ${item.amountCents} cents)`
    );
    err.status = 422;
    err.code = 'CERTIFIED_MAIL_REQUIRED';
    throw err;
  }

  const notice = {
    id: randomId('ddn'),
    itemId: item.id,
    reportingState: evalRes.reportingState,
    cycleKey: evalRes.cycleKey,
    mailClass,
    trackingNumber: String(input.trackingNumber || `USPS-${randomId('trk').toUpperCase()}`).trim(),
    sentAt: input.sentAt || state.governance?.asOfDate || new Date().toISOString(),
    responseDeadlineAt: evalRes.filingDeadlineAt,
    rpoReturned: Boolean(input.rpoReturned),
    status: 'SENT',
    dispatchedBy: actorLabel(actor),
    dispatchedById: actorIdentity(actor),
    certifiedBy: null,
    certifiedById: null,
    certifiedAt: null,
    certificate: null,
  };

  item.dueDiligence = notice;
  if (!Array.isArray(state.dueDiligenceNotices)) state.dueDiligenceNotices = [];
  state.dueDiligenceNotices.push(notice);

  appendAudit(state, {
    action: 'due_diligence.dispatched',
    actor,
    stateCode: item.reportingState,
    targetId: notice.id,
    details: { itemId: item.id, mailClass, trackingNumber: notice.trackingNumber, cycleKey: evalRes.cycleKey },
  });

  return { notice, item: { ...item, evaluation: evaluateItemDormancy(state, item) } };
}

function markDueDiligenceRpo(state, actor, noticeId, reason = 'Return to Sender — Undeliverable') {
  const notice = (state.dueDiligenceNotices || []).find((n) => n.id === noticeId);
  if (!notice) {
    const err = new Error('Due-diligence notice not found');
    err.status = 404;
    err.code = 'DD_NOTICE_NOT_FOUND';
    throw err;
  }
  notice.rpoReturned = true;
  notice.rpoReason = String(reason);
  notice.rpoRecordedAt = new Date().toISOString();
  const item = (state.items || []).find((i) => i.id === notice.itemId);
  if (item && item.dueDiligence && item.dueDiligence.id === notice.id) {
    item.dueDiligence.rpoReturned = true;
    item.dueDiligence.rpoReason = notice.rpoReason;
  }
  appendAudit(state, {
    action: 'due_diligence.rpo_recorded',
    actor,
    stateCode: notice.reportingState,
    targetId: notice.id,
    details: { itemId: notice.itemId, reason: notice.rpoReason },
  });
  return notice;
}

function certifyDueDiligence(state, actor, noticeId, input = {}) {
  assertNotFrozen(state);
  const notice = (state.dueDiligenceNotices || []).find((n) => n.id === noticeId);
  if (!notice) {
    const err = new Error('Due-diligence notice not found');
    err.status = 404;
    err.code = 'DD_NOTICE_NOT_FOUND';
    throw err;
  }
  if (notice.certificate) {
    const err = new Error('Due-diligence notice already certified');
    err.status = 409;
    err.code = 'DD_ALREADY_CERTIFIED';
    throw err;
  }
  if (actorIdentity(actor) === notice.dispatchedById) {
    const err = new Error('Dual-Control SoD: statutory due-diligence notice cannot be certified by the dispatcher');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const item = (state.items || []).find((i) => i.id === notice.itemId);
  const cert = signCertificate(state, 'EFDD1', {
    noticeId: notice.id,
    itemId: notice.itemId,
    externalRef: item ? item.externalRef : null,
    reportingState: notice.reportingState,
    cycleKey: notice.cycleKey,
    amountCents: item ? item.amountCents : 0,
    mailClass: notice.mailClass,
    trackingNumber: notice.trackingNumber,
    sentAt: notice.sentAt,
    rpoReturned: Boolean(notice.rpoReturned),
    dispatchedBy: notice.dispatchedBy,
    certifiedBy: actorLabel(actor),
    notes: String(input.notes || 'RUUPA Statutory Due-Diligence Outreach Attestation').trim(),
  });

  notice.certifiedBy = actorLabel(actor);
  notice.certifiedById = actorIdentity(actor);
  notice.certifiedAt = cert.issuedAt;
  notice.certificate = cert;

  if (item && item.dueDiligence && item.dueDiligence.id === notice.id) {
    item.dueDiligence = notice;
  }

  appendAudit(state, {
    action: 'due_diligence.certified',
    actor,
    stateCode: notice.reportingState,
    targetId: notice.id,
    details: { itemId: notice.itemId, kid: cert.kid },
  });

  return notice;
}

function computePortfolioMetrics(state, options = {}) {
  const asOf = options.asOfDate || state.governance?.asOfDate || '2026-09-15T00:00:00.000Z';
  const items = (state.items || []).map((i) => ({ ...i, evaluation: evaluateItemDormancy(state, i, asOf) }));
  let totalOpenCents = 0n;
  let readyToEscheatCents = 0n;
  let overdueCents = 0n;
  let penaltyExposureCents = 0n;
  let interestExposureCents = 0n;
  let remittedCents = 0n;
  let reactivatedCents = 0n;
  let exemptCents = 0n;

  const byState = {};
  for (const it of items) {
    const st = it.evaluation.reportingState;
    if (!byState[st]) {
      byState[st] = { stateCode: st, count: 0, openCents: 0, overdueCount: 0, ddRequiredCount: 0, readyCount: 0 };
    }
    byState[st].count++;
    const amt = BigInt(it.amountCents || 0);
    const cs = it.evaluation.computedStatus;
    if (cs === 'REMITTED') {
      remittedCents += amt;
    } else if (cs === 'OWNER_REACTIVATED' || cs === 'OWNER_CLAIMED') {
      reactivatedCents += amt;
    } else if (cs === 'EXEMPT_GIFT_CARD' || cs === 'EXEMPT_B2B') {
      exemptCents += amt;
    } else {
      totalOpenCents += amt;
      byState[st].openCents += Number(amt);
      if (cs === 'READY_TO_ESCHEAT') {
        readyToEscheatCents += amt;
        byState[st].readyCount++;
      } else if (cs === 'OVERDUE_UNREMITTED') {
        overdueCents += amt;
        byState[st].overdueCount++;
        penaltyExposureCents += BigInt(it.evaluation.penaltyExposureCents || 0);
        interestExposureCents += BigInt(it.evaluation.interestExposureCents || 0);
      } else if (cs === 'DUE_DILIGENCE_REQUIRED') {
        byState[st].ddRequiredCount++;
      }
    }
  }

  return {
    asOfDate: asOf,
    totalItems: items.length,
    totalOpenCents: Number(totalOpenCents),
    readyToEscheatCents: Number(readyToEscheatCents),
    overdueCents: Number(overdueCents),
    penaltyExposureCents: Number(penaltyExposureCents),
    interestExposureCents: Number(interestExposureCents),
    remittedCents: Number(remittedCents),
    reactivatedCents: Number(reactivatedCents),
    exemptCents: Number(exemptCents),
    overdueCount: items.filter((i) => i.evaluation.computedStatus === 'OVERDUE_UNREMITTED').length,
    ddRequiredCount: items.filter((i) => i.evaluation.computedStatus === 'DUE_DILIGENCE_REQUIRED').length,
    readyCount: items.filter((i) => i.evaluation.computedStatus === 'READY_TO_ESCHEAT').length,
    byState: Object.values(byState).sort((a, b) => b.openCents - a.openCents),
  };
}

module.exports = {
  assertNotFrozen,
  registerPropertyItem,
  recordOwnerActivity,
  resolveOwnerClaim,
  dispatchDueDiligence,
  markDueDiligenceRpo,
  certifyDueDiligence,
  computePortfolioMetrics,
};
