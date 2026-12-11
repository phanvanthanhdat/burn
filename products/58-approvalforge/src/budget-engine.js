'use strict';

const {
  randomId,
  sanitizeObject,
  actorLabel,
} = require('./security');

function createBudget(store, rawInput, actor = 'system') {
  const input = sanitizeObject(rawInput || {});
  const department = String(input.department || '').trim().toLowerCase();
  const costCenter = String(input.costCenter || '').trim().toUpperCase();
  const fiscalPeriod = String(input.fiscalPeriod || 'FY2026-Q4').trim();
  const allocatedCents = Number(input.allocatedCents);

  if (!department || !costCenter) {
    return { ok: false, status: 400, code: 'MISSING_BUDGET_FIELDS', error: 'department and costCenter are required' };
  }
  if (!Number.isInteger(allocatedCents) || allocatedCents < 0) {
    return { ok: false, status: 400, code: 'INVALID_ALLOCATED_CENTS', error: 'allocatedCents must be a non-negative integer' };
  }
  const dup = store.state.budgets.find(
    (b) => b.department === department && b.costCenter === costCenter && b.fiscalPeriod === fiscalPeriod,
  );
  if (dup) {
    return { ok: false, status: 409, code: 'BUDGET_EXISTS', error: `Budget already exists for ${department}/${costCenter}/${fiscalPeriod}` };
  }

  const now = new Date().toISOString();
  const budget = {
    id: randomId('bdg', 6),
    department,
    costCenter,
    fiscalPeriod,
    ownerEmail: String(input.ownerEmail || 'finance@company.io').trim().toLowerCase(),
    allocatedCents,
    warningThresholdPct: Number(input.warningThresholdPct) > 0 ? Number(input.warningThresholdPct) : 85,
    frozen: false,
    freezeReason: '',
    createdAt: now,
    updatedAt: now,
    createdBy: actorLabel(actor),
  };

  store.state.budgets.push(budget);
  store.appendAudit({
    action: 'budget.created',
    actor,
    resourceType: 'budget',
    resourceId: budget.id,
    details: { department, costCenter, fiscalPeriod, allocatedCents },
  });
  return { ok: true, budget };
}

function freezeBudget(store, budgetId, { frozen, reason = '' }, actor = 'system') {
  const budget = store.state.budgets.find((b) => b.id === budgetId || b.costCenter === String(budgetId).toUpperCase());
  if (!budget) {
    return { ok: false, status: 404, code: 'BUDGET_NOT_FOUND', error: `Budget "${budgetId}" not found` };
  }
  budget.frozen = Boolean(frozen);
  budget.freezeReason = budget.frozen ? String(reason || 'CFO budget freeze active').trim() : '';
  budget.updatedAt = new Date().toISOString();

  store.appendAudit({
    action: budget.frozen ? 'budget.frozen' : 'budget.unfrozen',
    actor,
    resourceType: 'budget',
    resourceId: budget.id,
    details: { costCenter: budget.costCenter, department: budget.department, reason: budget.freezeReason },
  });
  return { ok: true, budget };
}

function findBudget(store, { department, costCenter, fiscalPeriod = null }) {
  const dept = String(department || '').trim().toLowerCase();
  const cc = String(costCenter || '').trim().toUpperCase();
  return store.state.budgets.find((b) => {
    if (b.costCenter !== cc) return false;
    if (dept && b.department !== dept) return false;
    if (fiscalPeriod && b.fiscalPeriod !== fiscalPeriod) return false;
    return true;
  }) || null;
}

function computeBudgetSummary(store, budget) {
  let encumberedCents = 0;
  let spentCents = 0;

  // Pending requisitions (not yet converted to PO, not rejected/budget_hold)
  for (const req of store.state.requisitions || []) {
    if (req.costCenter !== budget.costCenter || req.fiscalPeriod !== budget.fiscalPeriod) continue;
    if (req.status === 'pending_approval') {
      encumberedCents += Number(req.totalCents) || 0;
    }
  }

  // Issued / active POs minus cleared invoice spend
  const clearedByPo = new Map();
  for (const m of store.state.matches || []) {
    if (m.status !== 'matched_cleared') continue;
    const inv = store.state.invoices.find((i) => i.id === m.invoiceId);
    const po = store.state.purchaseOrders.find((p) => p.poNumber === m.poNumber);
    if (!po || po.costCenter !== budget.costCenter || po.fiscalPeriod !== budget.fiscalPeriod) continue;
    const amt = Number(inv?.totalCents || m.invoicedTotalCents || 0);
    spentCents += amt;
    clearedByPo.set(po.poNumber, (clearedByPo.get(po.poNumber) || 0) + amt);
  }

  for (const po of store.state.purchaseOrders || []) {
    if (po.costCenter !== budget.costCenter || po.fiscalPeriod !== budget.fiscalPeriod) continue;
    if (po.status === 'voided' || po.status === 'closed') continue;
    const cleared = clearedByPo.get(po.poNumber) || 0;
    const remaining = Math.max(0, (Number(po.totalCents) || 0) - cleared);
    encumberedCents += remaining;
  }

  const availableCents = budget.allocatedCents - encumberedCents - spentCents;
  const committedCents = encumberedCents + spentCents;
  const utilizationPct = budget.allocatedCents > 0
    ? Math.round((committedCents / budget.allocatedCents) * 10000) / 100
    : (committedCents > 0 ? 100 : 0);

  let health = 'healthy';
  if (budget.frozen) health = 'frozen';
  else if (availableCents < 0) health = 'over_budget';
  else if (utilizationPct >= budget.warningThresholdPct) health = 'warning';

  return {
    ...budget,
    encumberedCents,
    spentCents,
    committedCents,
    availableCents,
    utilizationPct,
    health,
  };
}

function findActiveBudgetWaiver(store, { costCenter, requisitionId = null }, nowMs = Date.now()) {
  const cc = String(costCenter || '').toUpperCase();
  return (store.state.waivers || []).find((w) => {
    if (w.status !== 'approved') return false;
    if (w.waiverType !== 'budget_override' && w.waiverType !== 'emergency_spend') return false;
    if (new Date(w.expiresAt).getTime() <= nowMs) return false;
    if (w.requisitionId && requisitionId && w.requisitionId === requisitionId) return true;
    if (!w.requisitionId && w.costCenter === cc) return true;
    return false;
  }) || null;
}

function checkBudgetAvailability(store, { department, costCenter, fiscalPeriod = null, amountCents, requisitionId = null }) {
  if (store.state.workspaceFreeze?.frozen) {
    return {
      ok: false,
      status: 423,
      code: 'WORKSPACE_SPEND_FROZEN',
      error: `Global spend freeze active: ${store.state.workspaceFreeze.reason || 'CFO freeze'}`,
    };
  }
  const budget = findBudget(store, { department, costCenter, fiscalPeriod });
  if (!budget) {
    return {
      ok: false,
      status: 404,
      code: 'BUDGET_NOT_FOUND',
      error: `No budget registered for department "${department}" costCenter "${costCenter}"`,
    };
  }
  if (budget.frozen) {
    return {
      ok: false,
      status: 423,
      code: 'BUDGET_FROZEN',
      error: `Budget ${budget.costCenter} is frozen: ${budget.freezeReason}`,
      budget,
    };
  }
  const summary = computeBudgetSummary(store, budget);
  const waiver = findActiveBudgetWaiver(store, { costCenter: budget.costCenter, requisitionId });
  const extraCents = waiver ? Number(waiver.extraCents || 0) : 0;
  const effectiveAvailable = summary.availableCents + extraCents;

  if (amountCents > effectiveAvailable) {
    return {
      ok: false,
      status: 409,
      code: 'BUDGET_EXCEEDED',
      error: `Requested ${amountCents} cents exceeds available budget ${effectiveAvailable} cents for ${budget.costCenter}`,
      budget: summary,
      shortfallCents: amountCents - effectiveAvailable,
    };
  }

  return {
    ok: true,
    budget: summary,
    waiverApplied: waiver ? waiver.id : null,
  };
}

module.exports = {
  createBudget,
  freezeBudget,
  findBudget,
  computeBudgetSummary,
  findActiveBudgetWaiver,
  checkBudgetAvailability,
};
