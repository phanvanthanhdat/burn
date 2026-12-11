'use strict';

const {
  randomId,
  sha256Hex,
  canonicalJson,
  sanitizeObject,
  scrubSecretsDeep,
  signEd25519Certificate,
  actorLabel,
} = require('./security');
const { selectPolicyForRequisition, resolveApprovalChain } = require('./policy-engine');
const { checkBudgetAvailability, findBudget } = require('./budget-engine');

function normalizeLineItems(rawItems) {
  if (!Array.isArray(rawItems) || rawItems.length === 0) {
    return { ok: false, error: 'At least one line item is required' };
  }
  const items = [];
  let totalCents = 0;
  for (let i = 0; i < rawItems.length; i += 1) {
    const it = rawItems[i] || {};
    const sku = String(it.sku || `ITEM-${i + 1}`).trim();
    const description = String(it.description || '').trim();
    const qty = Number(it.qty);
    const unitPriceCents = Number(it.unitPriceCents);
    if (!description) {
      return { ok: false, error: `Line item #${i + 1} requires description` };
    }
    if (!Number.isInteger(qty) || qty <= 0) {
      return { ok: false, error: `Line item #${i + 1} qty must be a positive integer` };
    }
    if (!Number.isInteger(unitPriceCents) || unitPriceCents < 0) {
      return { ok: false, error: `Line item #${i + 1} unitPriceCents must be a non-negative integer` };
    }
    const lineTotalCents = qty * unitPriceCents;
    totalCents += lineTotalCents;
    items.push({
      sku,
      description,
      qty,
      unitPriceCents,
      lineTotalCents,
    });
  }
  return { ok: true, items, totalCents };
}

function createRequisition(store, rawInput, actor = 'system') {
  const input = sanitizeObject(rawInput || {});

  if (input.idempotencyKey) {
    const existing = store.state.requisitions.find((r) => r.idempotencyKey === String(input.idempotencyKey));
    if (existing) {
      return { ok: true, idempotentReplay: true, requisition: existing };
    }
  }

  const department = String(input.department || '').trim().toLowerCase();
  const costCenter = String(input.costCenter || '').trim().toUpperCase();
  const category = String(input.category || 'software').trim().toLowerCase();
  const vendorId = String(input.vendorId || '').trim();
  const vendorName = String(input.vendorName || vendorId).trim();
  const vendorRiskTier = String(input.vendorRiskTier || 'low').trim().toLowerCase();

  if (!department || !costCenter || !vendorId) {
    return { ok: false, status: 400, code: 'MISSING_REQUISITION_FIELDS', error: 'department, costCenter, and vendorId are required' };
  }

  const normItems = normalizeLineItems(input.lineItems);
  if (!normItems.ok) {
    return { ok: false, status: 400, code: 'INVALID_LINE_ITEMS', error: normItems.error };
  }

  const policy = selectPolicyForRequisition(store, {
    policyKey: input.policyKey || null,
    department,
    category,
  });
  if (!policy) {
    return { ok: false, status: 404, code: 'NO_MATCHING_DOA_POLICY', error: `No DoA policy matched department="${department}" category="${category}"` };
  }

  const budgetObj = findBudget(store, {
    department,
    costCenter,
    fiscalPeriod: input.fiscalPeriod || null,
  });
  const fiscalPeriod = input.fiscalPeriod || budgetObj?.fiscalPeriod || 'FY2026-Q4';

  const budgetCheck = checkBudgetAvailability(store, {
    department,
    costCenter,
    fiscalPeriod,
    amountCents: normItems.totalCents,
  });

  let initialStatus = 'pending_approval';
  let budgetShortfallCents = 0;

  if (!budgetCheck.ok) {
    if (budgetCheck.code === 'BUDGET_EXCEEDED' && input.allowOverBudgetHold === true) {
      initialStatus = 'budget_hold';
      budgetShortfallCents = budgetCheck.shortfallCents || 0;
    } else {
      return budgetCheck;
    }
  }

  const approvalSteps = resolveApprovalChain(store, policy, {
    amountCents: normItems.totalCents,
    department,
    vendorRiskTier,
  });

  const scrubbedNotes = scrubSecretsDeep(String(input.notes || ''));
  const scrubbedInternal = scrubSecretsDeep(String(input.internalNotes || ''));
  const requesterEmail = String(input.requesterEmail || actorLabel(actor)).trim().toLowerCase();
  const now = new Date().toISOString();

  const requisitionCore = {
    department,
    costCenter,
    fiscalPeriod,
    category,
    vendorId,
    vendorName,
    vendorRiskTier,
    policyKey: policy.policyKey,
    policyVersion: policy.version,
    lineItems: normItems.items,
    totalCents: normItems.totalCents,
    currency: String(input.currency || store.state.currency || 'USD').toUpperCase(),
  };

  const requisition = {
    id: randomId('req', 6),
    idempotencyKey: input.idempotencyKey ? String(input.idempotencyKey) : null,
    title: String(input.title || `${vendorName} Purchase Requisition`).trim(),
    ...requisitionCore,
    requisitionSha256: sha256Hex(canonicalJson(requisitionCore)),
    requesterEmail,
    requesterActor: actorLabel(actor),
    status: initialStatus,
    budgetShortfallCents,
    approvalSteps,
    currentStepOrder: 1,
    poNumber: null,
    notes: scrubbedNotes.value,
    internalNotes: scrubbedInternal.value,
    redactedSecrets: scrubbedNotes.redactedCount + scrubbedInternal.redactedCount,
    createdAt: now,
    updatedAt: now,
  };

  store.state.requisitions.push(requisition);
  store.appendAudit({
    action: 'requisition.created',
    actor,
    resourceType: 'requisition',
    resourceId: requisition.id,
    details: {
      department,
      costCenter,
      vendorId,
      totalCents: requisition.totalCents,
      status: requisition.status,
      stepCount: approvalSteps.length,
    },
  });

  return { ok: true, requisition };
}

function issuePurchaseOrderForRequisition(store, req, actor = 'system') {
  const poNumber = store.nextPoNumber();
  const now = new Date().toISOString();
  const policy = store.state.doaPolicies.find((p) => p.policyKey === req.policyKey);

  const poCore = {
    poNumber,
    requisitionId: req.id,
    requisitionSha256: req.requisitionSha256,
    department: req.department,
    costCenter: req.costCenter,
    fiscalPeriod: req.fiscalPeriod,
    vendorId: req.vendorId,
    vendorName: req.vendorName,
    currency: req.currency,
    lineItems: req.lineItems,
    totalCents: req.totalCents,
    approvedChain: req.approvalSteps.map((s) => ({
      stepOrder: s.stepOrder,
      tierName: s.tierName,
      approvals: s.approvals,
    })),
  };

  const certificate = signEd25519Certificate('AFPO1', poCore, store.state.signingKeys.active);

  const po = {
    id: randomId('po', 6),
    ...poCore,
    status: 'issued',
    policyKey: req.policyKey,
    priceTolerancePct: policy ? policy.priceTolerancePct : 2.0,
    amountToleranceCents: policy ? policy.amountToleranceCents : 2500,
    requireGoodsReceipt: policy ? policy.requireGoodsReceipt : true,
    notes: req.notes,
    internalNotes: req.internalNotes,
    certificate,
    issuedAt: now,
    updatedAt: now,
    issuedBy: actorLabel(actor),
    voidReason: null,
    voidedAt: null,
  };

  store.state.purchaseOrders.push(po);
  req.poNumber = poNumber;
  req.status = 'approved';
  req.updatedAt = now;

  store.appendAudit({
    action: 'po.issued',
    actor,
    resourceType: 'purchase_order',
    resourceId: poNumber,
    details: {
      requisitionId: req.id,
      vendorId: po.vendorId,
      totalCents: po.totalCents,
      certKid: certificate.kid,
    },
  });

  return po;
}

function decideApprovalStep(store, reqId, rawDecision, actor = 'system') {
  const req = store.state.requisitions.find((r) => r.id === reqId);
  if (!req) {
    return { ok: false, status: 404, code: 'REQUISITION_NOT_FOUND', error: `Requisition "${reqId}" not found` };
  }
  if (req.status === 'budget_hold') {
    return { ok: false, status: 409, code: 'REQUISITION_ON_BUDGET_HOLD', error: 'Requisition is on budget_hold awaiting an approved CFO budget waiver (AFWA1)' };
  }
  if (req.status !== 'pending_approval') {
    return { ok: false, status: 409, code: 'REQUISITION_NOT_PENDING', error: `Requisition is in status "${req.status}"` };
  }

  const input = sanitizeObject(rawDecision || {});
  const decision = String(input.decision || '').trim().toLowerCase();
  if (!['approve', 'reject'].includes(decision)) {
    return { ok: false, status: 400, code: 'INVALID_DECISION', error: 'decision must be "approve" or "reject"' };
  }

  const approverEmail = String(input.approverEmail || actorLabel(actor)).trim().toLowerCase();
  const approverRole = typeof actor === 'object' && actor?.role ? actor.role : String(input.approverRole || 'approver');

  // Strict Segregation of Duties (SoD): requester cannot approve their own requisition
  if (
    decision === 'approve' &&
    (approverEmail === req.requesterEmail || actorLabel(actor).toLowerCase() === String(req.requesterActor || '').toLowerCase())
  ) {
    return {
      ok: false,
      status: 409,
      code: 'SELF_APPROVAL_FORBIDDEN',
      error: 'Segregation of Duties violation: requester cannot approve their own purchase requisition',
    };
  }

  const step = req.approvalSteps.find((s) => s.status === 'pending');
  if (!step) {
    return { ok: false, status: 409, code: 'NO_PENDING_STEP', error: 'No pending approval step found' };
  }

  // Role authorization for current tier (admin & cfo can satisfy lower tiers unless restricted; delegate satisfies assigned approver)
  const isDelegate = step.activeDelegateEmail && approverEmail === step.activeDelegateEmail;
  const roleSatisfied =
    approverRole === 'admin' ||
    approverRole === step.requiredRole ||
    (approverRole === 'cfo' && ['approver', 'procurement', 'cfo'].includes(step.requiredRole)) ||
    isDelegate;

  if (!roleSatisfied) {
    return {
      ok: false,
      status: 403,
      code: 'APPROVER_ROLE_MISMATCH',
      error: `Step "${step.tierName}" requires role "${step.requiredRole}"${step.activeDelegateEmail ? ` or delegate "${step.activeDelegateEmail}"` : ''}`,
    };
  }

  // Prevent same approver from signing multiple distinct tiers on the same requisition
  if (decision === 'approve') {
    const signedEarlierTier = req.approvalSteps.some(
      (s) => s.stepOrder !== step.stepOrder && s.approvals.some((a) => a.approverEmail === approverEmail),
    );
    if (signedEarlierTier) {
      return {
        ok: false,
        status: 409,
        code: 'DUPLICATE_TIER_APPROVER',
        error: 'Segregation of Duties violation: the same approver cannot sign multiple distinct tiers on one requisition',
      };
    }
    if (step.approvals.some((a) => a.approverEmail === approverEmail)) {
      return {
        ok: false,
        status: 409,
        code: 'ALREADY_APPROVED_STEP',
        error: `Approver "${approverEmail}" already approved step ${step.stepOrder}`,
      };
    }
  }

  const now = new Date().toISOString();
  const comment = scrubSecretsDeep(String(input.comment || '')).value;

  if (decision === 'reject') {
    step.status = 'rejected';
    step.decidedAt = now;
    step.approvals.push({
      approverEmail,
      approverActor: actorLabel(actor),
      decision: 'reject',
      comment,
      actedAsDelegateFor: isDelegate ? step.assignedApproverEmail : null,
      decidedAt: now,
    });
    req.status = 'rejected';
    req.updatedAt = now;
    store.appendAudit({
      action: 'requisition.rejected',
      actor,
      resourceType: 'requisition',
      resourceId: req.id,
      details: { stepOrder: step.stepOrder, approverEmail, comment },
    });
    return { ok: true, requisition: req, purchaseOrder: null };
  }

  step.approvals.push({
    approverEmail,
    approverActor: actorLabel(actor),
    decision: 'approve',
    comment,
    actedAsDelegateFor: isDelegate ? step.assignedApproverEmail : null,
    delegationId: isDelegate ? step.delegationId : null,
    decidedAt: now,
  });

  if (step.approvals.length >= (step.quorum || 1)) {
    step.status = 'approved';
    step.decidedAt = now;

    const nextStep = req.approvalSteps.find((s) => s.status === 'waiting');
    if (nextStep) {
      nextStep.status = 'pending';
      req.currentStepOrder = nextStep.stepOrder;
      req.updatedAt = now;
      store.appendAudit({
        action: 'requisition.step_approved',
        actor,
        resourceType: 'requisition',
        resourceId: req.id,
        details: { stepOrder: step.stepOrder, nextStepOrder: nextStep.stepOrder, approverEmail },
      });
      return { ok: true, requisition: req, purchaseOrder: null };
    }

    // All steps approved -> issue immutable Ed25519-sealed Purchase Order
    const po = issuePurchaseOrderForRequisition(store, req, actor);
    return { ok: true, requisition: req, purchaseOrder: po };
  }

  req.updatedAt = now;
  store.appendAudit({
    action: 'requisition.quorum_progress',
    actor,
    resourceType: 'requisition',
    resourceId: req.id,
    details: { stepOrder: step.stepOrder, count: step.approvals.length, quorum: step.quorum },
  });
  return { ok: true, requisition: req, purchaseOrder: null };
}

function voidPurchaseOrder(store, poIdentifier, reason = '', actor = 'system') {
  const po = store.state.purchaseOrders.find((p) => p.poNumber === poIdentifier || p.id === poIdentifier);
  if (!po) {
    return { ok: false, status: 404, code: 'PO_NOT_FOUND', error: `Purchase Order "${poIdentifier}" not found` };
  }
  if (po.status === 'voided') {
    return { ok: false, status: 409, code: 'PO_ALREADY_VOIDED', error: `PO ${po.poNumber} is already voided` };
  }
  const hasClearedMatch = store.state.matches.some(
    (m) => m.poNumber === po.poNumber && m.status === 'matched_cleared',
  );
  if (hasClearedMatch) {
    return { ok: false, status: 409, code: 'PO_HAS_CLEARED_INVOICES', error: `Cannot void PO ${po.poNumber}: cleared invoices exist` };
  }

  po.status = 'voided';
  po.voidReason = String(reason || 'Voided by procurement/CFO').trim();
  po.voidedAt = new Date().toISOString();
  po.updatedAt = po.voidedAt;

  store.appendAudit({
    action: 'po.voided',
    actor,
    resourceType: 'purchase_order',
    resourceId: po.poNumber,
    details: { reason: po.voidReason },
  });

  return { ok: true, purchaseOrder: po };
}

module.exports = {
  normalizeLineItems,
  createRequisition,
  issuePurchaseOrderForRequisition,
  decideApprovalStep,
  voidPurchaseOrder,
};
