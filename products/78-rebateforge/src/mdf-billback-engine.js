'use strict';

const crypto = require('node:crypto');
const { appendAudit, sha256Hex, actorLabel, actorIdentity } = require('./security');
const { mulBpsRound } = require('./agreement-engine');
const { isPeriodLocked } = require('./accrual-engine');

const VALID_MDF_CATEGORIES = new Set([
  'WEBINAR',
  'TRADESHOW',
  'CO_BRANDED_CAMPAIGN',
  'CUSTOMER_WORKSHOP',
  'DEMOS_POC',
  'SALES_ENABLEMENT',
]);

function normalizeInvoiceRef(ref) {
  return String(ref || '')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '');
}

function allocateMdfBudget(state, input, actor = 'system') {
  if (!Array.isArray(state.mdfBudgets)) state.mdfBudgets = [];
  const partner = (state.partners || []).find((p) => p.id === input.partnerId);
  if (!partner) {
    const err = new Error(`Partner not found: ${input.partnerId}`);
    err.status = 404;
    err.code = 'PARTNER_NOT_FOUND';
    throw err;
  }
  const period = String(input.period || '2026-Q4').trim();
  const allocatedCents = Math.round(Number(input.allocatedCents));
  if (!Number.isInteger(allocatedCents) || allocatedCents <= 0) {
    const err = new Error('allocatedCents must be a positive integer');
    err.status = 400;
    err.code = 'INVALID_MDF_BUDGET';
    throw err;
  }
  const claimDeadline = String(input.claimDeadline || '2027-01-31').trim();
  const eligibleCategories =
    Array.isArray(input.eligibleCategories) && input.eligibleCategories.length > 0
      ? input.eligibleCategories.map((c) => String(c).trim().toUpperCase())
      : Array.from(VALID_MDF_CATEGORIES);

  const budget = {
    id: input.id || `mdf_${crypto.randomBytes(5).toString('hex')}`,
    partnerId: partner.id,
    period,
    currency: String(input.currency || partner.currency || 'USD').trim().toUpperCase(),
    allocatedCents,
    coPayReimbursementBps: Number.isInteger(Number(input.coPayReimbursementBps))
      ? Math.max(100, Math.min(10000, Number(input.coPayReimbursementBps)))
      : 5000, // default 50% co-op match
    claimDeadline,
    eligibleCategories,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.mdfBudgets.push(budget);
  appendAudit(state, {
    action: 'mdf.budget_allocated',
    actor,
    partnerId: partner.id,
    targetId: budget.id,
    details: { period, allocatedCents, coPayReimbursementBps: budget.coPayReimbursementBps, claimDeadline },
  });
  return budget;
}

function getMdfBudgetUtilization(state, budgetId) {
  const budget = (state.mdfBudgets || []).find((b) => b.id === budgetId);
  if (!budget) return null;
  const claims = (state.mdfClaims || []).filter((c) => c.budgetId === budget.id && c.status !== 'REJECTED');
  const committedCents = claims.reduce((s, c) => s + Number(c.reimbursableCents || 0), 0);
  const approvedCents = claims
    .filter((c) => c.status === 'APPROVED')
    .reduce((s, c) => s + Number(c.approvedCents || 0), 0);
  return {
    ...budget,
    committedCents,
    approvedCents,
    remainingCents: Math.max(0, budget.allocatedCents - committedCents),
    claimCount: claims.length,
  };
}

function submitMdfClaim(state, input, actor = 'system') {
  if (!Array.isArray(state.mdfClaims)) state.mdfClaims = [];
  if (state.governance && state.governance.auditFreeze && state.governance.auditFreeze.active) {
    const err = new Error('Global finance audit freeze is active; MDF claims blocked');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }

  const budget = (state.mdfBudgets || []).find((b) => b.id === input.budgetId);
  if (!budget) {
    const err = new Error(`MDF budget not found: ${input.budgetId}`);
    err.status = 404;
    err.code = 'MDF_BUDGET_NOT_FOUND';
    throw err;
  }
  if (input.partnerId && input.partnerId !== budget.partnerId) {
    const err = new Error('Partner mismatch for MDF budget');
    err.status = 403;
    err.code = 'PARTNER_SCOPE_FORBIDDEN';
    throw err;
  }
  if (isPeriodLocked(state, budget.partnerId, budget.period)) {
    const err = new Error(`Period ${budget.period} is locked for partner ${budget.partnerId}`);
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }

  const submittedDate = String(input.submittedDate || new Date().toISOString().slice(0, 10)).trim();
  if (Date.parse(submittedDate) > Date.parse(budget.claimDeadline)) {
    const err = new Error(
      `MDF claim submitted on ${submittedDate} is past statutory claim deadline ${budget.claimDeadline}`
    );
    err.status = 409;
    err.code = 'CLAIM_WINDOW_EXPIRED';
    throw err;
  }

  const category = String(input.category || '').trim().toUpperCase();
  if (!budget.eligibleCategories.includes(category)) {
    const err = new Error(`MDF activity category ${category || 'missing'} is not eligible under budget ${budget.id}`);
    err.status = 422;
    err.code = 'INELIGIBLE_MDF_CATEGORY';
    throw err;
  }

  const vendorInvoiceNumber = String(input.vendorInvoiceNumber || '').trim();
  if (!vendorInvoiceNumber) {
    const err = new Error('vendorInvoiceNumber is required for MDF Proof-of-Performance audit');
    err.status = 400;
    err.code = 'MISSING_VENDOR_INVOICE';
    throw err;
  }
  const normalizedInvoice = normalizeInvoiceRef(vendorInvoiceNumber);
  const proofContent = String(input.proofSummary || input.proofContent || '').trim();
  const proofSha256 = input.proofSha256
    ? String(input.proofSha256).trim().toLowerCase()
    : proofContent
      ? sha256Hex(proofContent)
      : null;

  if (!proofSha256) {
    const err = new Error('Proof-of-Performance hash (proofSha256) or proofSummary is required');
    err.status = 400;
    err.code = 'MISSING_POP_EVIDENCE';
    throw err;
  }

  // Anti-Duplicate PoP Fraud Guard: detect duplicate invoice ref for same partner OR identical receipt digest globally
  const duplicateInvoice = state.mdfClaims.find(
    (c) => c.partnerId === budget.partnerId && c.normalizedInvoice === normalizedInvoice && c.status !== 'REJECTED'
  );
  const duplicateProof = state.mdfClaims.find(
    (c) => c.proofSha256 === proofSha256 && c.status !== 'REJECTED'
  );
  if (duplicateInvoice || duplicateProof) {
    const match = duplicateInvoice || duplicateProof;
    const reason = duplicateInvoice ? 'DUPLICATE_VENDOR_INVOICE' : 'DUPLICATE_POP_DIGEST';
    appendAudit(state, {
      action: 'mdf.duplicate_fraud_blocked',
      actor,
      partnerId: budget.partnerId,
      targetId: match.id,
      details: { reason, vendorInvoiceNumber, proofSha256, conflictingClaimId: match.id },
    });
    const err = new Error(
      `Anti-duplicate MDF fraud guard triggered (${reason}): matches existing claim ${match.id}`
    );
    err.status = 409;
    err.code = 'DUPLICATE_MDF_CLAIM';
    err.details = { reason, conflictingClaimId: match.id };
    throw err;
  }

  const spendCents = Math.round(Number(input.spendCents));
  if (!Number.isInteger(spendCents) || spendCents <= 0) {
    const err = new Error('spendCents must be a positive integer');
    err.status = 400;
    err.code = 'INVALID_SPEND_CENTS';
    throw err;
  }
  const reimbursableCents = mulBpsRound(spendCents, budget.coPayReimbursementBps);
  const util = getMdfBudgetUtilization(state, budget.id);
  if (reimbursableCents > util.remainingCents) {
    const err = new Error(
      `MDF claim reimbursement (${reimbursableCents} cents) exceeds remaining budget (${util.remainingCents} cents)`
    );
    err.status = 422;
    err.code = 'MDF_BUDGET_EXCEEDED';
    err.details = { reimbursableCents, remainingCents: util.remainingCents };
    throw err;
  }

  const claim = {
    id: input.id || `mdfc_${crypto.randomBytes(5).toString('hex')}`,
    budgetId: budget.id,
    partnerId: budget.partnerId,
    period: budget.period,
    currency: budget.currency,
    activityName: String(input.activityName || `${category} Campaign`).trim(),
    category,
    vendorName: String(input.vendorName || 'External Marketing Vendor').trim(),
    vendorInvoiceNumber,
    normalizedInvoice,
    spendCents,
    coPayReimbursementBps: budget.coPayReimbursementBps,
    reimbursableCents,
    approvedCents: 0,
    proofSha256,
    proofVaultArtifactId: input.proofVaultArtifactId || null,
    submittedDate,
    status: 'PENDING_APPROVAL',
    submittedBy: actorLabel(actor),
    submittedByIdentity: actorIdentity(actor),
    submittedAt: new Date().toISOString(),
    reviewedBy: null,
    reviewedAt: null,
    reviewNotes: null,
  };

  state.mdfClaims.push(claim);
  appendAudit(state, {
    action: 'mdf.claim_submitted',
    actor,
    partnerId: budget.partnerId,
    targetId: claim.id,
    details: {
      budgetId: budget.id,
      category,
      spendCents,
      reimbursableCents,
      vendorInvoiceNumber,
      proofSha256,
    },
  });
  return claim;
}

function reviewMdfClaim(state, claimId, decision, actor = 'system', notes = '') {
  const claim = (state.mdfClaims || []).find((c) => c.id === claimId);
  if (!claim) {
    const err = new Error(`MDF claim not found: ${claimId}`);
    err.status = 404;
    err.code = 'MDF_CLAIM_NOT_FOUND';
    throw err;
  }
  if (claim.status !== 'PENDING_APPROVAL') {
    const err = new Error(`MDF claim ${claimId} is already ${claim.status}`);
    err.status = 409;
    err.code = 'MDF_CLAIM_FINALIZED';
    throw err;
  }
  const reviewerId = actorIdentity(actor);
  if (claim.submittedByIdentity && claim.submittedByIdentity === reviewerId) {
    const err = new Error('Segregation of Duties violation: MDF claim submitter cannot self-approve');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  const normDecision = String(decision || '').trim().toUpperCase();
  if (!['APPROVED', 'REJECTED'].includes(normDecision)) {
    const err = new Error('decision must be APPROVED or REJECTED');
    err.status = 400;
    err.code = 'INVALID_DECISION';
    throw err;
  }

  claim.status = normDecision;
  claim.approvedCents = normDecision === 'APPROVED' ? claim.reimbursableCents : 0;
  claim.reviewedBy = actorLabel(actor);
  claim.reviewedByIdentity = reviewerId;
  claim.reviewedAt = new Date().toISOString();
  claim.reviewNotes = String(notes || '').trim();

  appendAudit(state, {
    action: `mdf.claim_${normDecision.toLowerCase()}`,
    actor,
    partnerId: claim.partnerId,
    targetId: claim.id,
    details: { approvedCents: claim.approvedCents, notes: claim.reviewNotes },
  });
  return claim;
}

function submitSpaBillbackClaim(state, input, actor = 'system') {
  if (!Array.isArray(state.spaClaims)) state.spaClaims = [];
  if (state.governance && state.governance.auditFreeze && state.governance.auditFreeze.active) {
    const err = new Error('Global finance audit freeze is active; SPA billback claims blocked');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }

  const agreement = (state.agreements || []).find((a) => a.id === input.agreementId);
  if (!agreement || agreement.rebateType !== 'SPA_BILLBACK') {
    const err = new Error(`SPA_BILLBACK agreement not found: ${input.agreementId}`);
    err.status = 404;
    err.code = 'SPA_AGREEMENT_NOT_FOUND';
    throw err;
  }
  if (agreement.status !== 'ACTIVE') {
    const err = new Error(`SPA agreement ${agreement.id} must be signed/ACTIVE before claiming billbacks`);
    err.status = 409;
    err.code = 'AGREEMENT_UNSIGNED';
    throw err;
  }
  if (isPeriodLocked(state, agreement.partnerId, agreement.period)) {
    const err = new Error(`Period ${agreement.period} is locked for partner ${agreement.partnerId}`);
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }

  const shipDate = String(input.shipDate || new Date().toISOString().slice(0, 10)).trim();
  if (Date.parse(shipDate) < Date.parse(agreement.effectiveFrom) || Date.parse(shipDate) > Date.parse(agreement.effectiveTo)) {
    const err = new Error(`Ship date ${shipDate} falls outside SPA effective window ${agreement.effectiveFrom}..${agreement.effectiveTo}`);
    err.status = 422;
    err.code = 'SPA_OUTSIDE_DATE_WINDOW';
    throw err;
  }

  const sku = String(input.sku || '').trim().toUpperCase();
  const endCustomer = String(input.endCustomer || '').trim();
  const spaItem = (agreement.spaItems || []).find(
    (it) =>
      it.sku === sku &&
      (it.authorizedEndCustomer === '*' ||
        it.authorizedEndCustomer.toLowerCase() === endCustomer.toLowerCase())
  );
  if (!spaItem) {
    const err = new Error(`SKU ${sku} / end-customer ${endCustomer || '(none)'} not authorized under SPA ${agreement.id}`);
    err.status = 422;
    err.code = 'SPA_UNAUTHORIZED_ITEM';
    throw err;
  }

  const units = Math.round(Number(input.units));
  if (!Number.isInteger(units) || units <= 0) {
    const err = new Error('units must be a positive integer');
    err.status = 400;
    err.code = 'INVALID_UNITS';
    throw err;
  }

  const usedUnits = state.spaClaims
    .filter((c) => c.agreementId === agreement.id && c.sku === sku && c.status !== 'REJECTED')
    .reduce((s, c) => s + Number(c.units || 0), 0);

  if (usedUnits + units > spaItem.maxUnits) {
    const err = new Error(
      `SPA quantity cap exceeded for ${sku}: requested ${units} + prior ${usedUnits} > cap ${spaItem.maxUnits}`
    );
    err.status = 422;
    err.code = 'SPA_CAP_EXCEEDED';
    throw err;
  }

  const unitCreditCents = spaItem.standardWholesaleCents - spaItem.spaAuthorizedCents;
  const billbackCents = Number(BigInt(unitCreditCents) * BigInt(units));

  const claim = {
    id: input.id || `spa_${crypto.randomBytes(5).toString('hex')}`,
    agreementId: agreement.id,
    partnerId: agreement.partnerId,
    period: agreement.period,
    currency: agreement.currency,
    sku,
    endCustomer: endCustomer || spaItem.authorizedEndCustomer,
    distributorInvoiceNumber: String(input.distributorInvoiceNumber || `POS-${crypto.randomBytes(3).toString('hex').toUpperCase()}`).trim(),
    shipDate,
    units,
    standardWholesaleCents: spaItem.standardWholesaleCents,
    spaAuthorizedCents: spaItem.spaAuthorizedCents,
    unitCreditCents,
    billbackCents,
    status: 'APPROVED', // Deterministic contract-verified billback
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.spaClaims.push(claim);
  appendAudit(state, {
    action: 'spa.billback_recorded',
    actor,
    partnerId: agreement.partnerId,
    targetId: claim.id,
    details: {
      agreementId: agreement.id,
      sku,
      endCustomer: claim.endCustomer,
      units,
      billbackCents,
    },
  });
  return claim;
}

module.exports = {
  VALID_MDF_CATEGORIES,
  allocateMdfBudget,
  getMdfBudgetUtilization,
  submitMdfClaim,
  reviewMdfClaim,
  submitSpaBillbackClaim,
};
