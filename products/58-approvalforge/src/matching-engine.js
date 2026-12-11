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
const { findBudget } = require('./budget-engine');

function recordGoodsReceipt(store, rawInput, actor = 'system') {
  const input = sanitizeObject(rawInput || {});
  const po = store.state.purchaseOrders.find(
    (p) => p.poNumber === input.poNumber || p.id === input.poId,
  );
  if (!po) {
    return { ok: false, status: 404, code: 'PO_NOT_FOUND', error: `Purchase Order "${input.poNumber || input.poId}" not found` };
  }
  if (po.status === 'voided') {
    return { ok: false, status: 409, code: 'PO_VOIDED', error: `Cannot record receipt against voided PO ${po.poNumber}` };
  }

  const rawItems = Array.isArray(input.lineItems) && input.lineItems.length > 0
    ? input.lineItems
    : po.lineItems.map((l) => ({ sku: l.sku, receivedQty: l.qty }));

  const items = [];
  for (const it of rawItems) {
    const sku = String(it.sku || '').trim();
    const receivedQty = Number(it.receivedQty);
    if (!sku || !Number.isInteger(receivedQty) || receivedQty < 0) {
      return { ok: false, status: 400, code: 'INVALID_RECEIPT_ITEM', error: `Invalid receipt line item for sku "${sku}"` };
    }
    items.push({ sku, receivedQty });
  }

  const now = new Date().toISOString();
  const receipt = {
    id: randomId('grn', 6),
    poNumber: po.poNumber,
    vendorId: po.vendorId,
    deliveryReference: String(input.deliveryReference || randomId('dlv', 4)).trim(),
    lineItems: items,
    receivedBy: String(input.receivedBy || actorLabel(actor)).trim().toLowerCase(),
    notes: scrubSecretsDeep(String(input.notes || '')).value,
    receivedAt: now,
  };

  store.state.goodsReceipts.push(receipt);

  // Check if PO is fully or partially received
  const cumReceived = getCumulativeReceivedBySku(store, po.poNumber);
  const allFulfilled = po.lineItems.every((l) => (cumReceived.get(l.sku) || 0) >= l.qty);
  po.status = allFulfilled ? 'received' : 'partially_received';
  po.updatedAt = now;

  store.appendAudit({
    action: 'goods_receipt.recorded',
    actor,
    resourceType: 'goods_receipt',
    resourceId: receipt.id,
    details: { poNumber: po.poNumber, deliveryReference: receipt.deliveryReference, poStatus: po.status },
  });

  return { ok: true, receipt, purchaseOrder: po };
}

function getCumulativeReceivedBySku(store, poNumber) {
  const map = new Map();
  for (const grn of store.state.goodsReceipts || []) {
    if (grn.poNumber !== poNumber) continue;
    for (const it of grn.lineItems || []) {
      map.set(it.sku, (map.get(it.sku) || 0) + Number(it.receivedQty || 0));
    }
  }
  return map;
}

function submitVendorInvoice(store, rawInput, actor = 'system') {
  const input = sanitizeObject(rawInput || {});
  const po = store.state.purchaseOrders.find(
    (p) => p.poNumber === input.poNumber || p.id === input.poId,
  );
  if (!po) {
    return { ok: false, status: 404, code: 'PO_NOT_FOUND', error: `Purchase Order "${input.poNumber || input.poId}" not found` };
  }
  if (po.status === 'voided') {
    return { ok: false, status: 409, code: 'PO_VOIDED', error: `Cannot invoice voided PO ${po.poNumber}` };
  }

  const vendorId = String(input.vendorId || po.vendorId).trim();
  if (vendorId !== po.vendorId) {
    return { ok: false, status: 403, code: 'VENDOR_MISMATCH', error: 'Invoice vendorId does not match Purchase Order vendorId' };
  }

  const invoiceNumber = String(input.invoiceNumber || '').trim();
  if (!invoiceNumber) {
    return { ok: false, status: 400, code: 'MISSING_INVOICE_NUMBER', error: 'invoiceNumber is required' };
  }

  const normInvNum = invoiceNumber.toUpperCase();
  const duplicate = store.state.invoices.find(
    (inv) => inv.vendorId === vendorId && inv.normalizedInvoiceNumber === normInvNum && inv.status !== 'rejected',
  );
  if (duplicate) {
    return {
      ok: false,
      status: 409,
      code: 'DUPLICATE_INVOICE',
      error: `Duplicate invoice "${invoiceNumber}" detected for vendor "${vendorId}" (existing: ${duplicate.id})`,
      existingInvoiceId: duplicate.id,
    };
  }

  const rawItems = Array.isArray(input.lineItems) && input.lineItems.length > 0
    ? input.lineItems
    : po.lineItems.map((l) => ({ sku: l.sku, description: l.description, qty: l.qty, unitPriceCents: l.unitPriceCents }));

  const items = [];
  let subtotalCents = 0;
  for (let i = 0; i < rawItems.length; i += 1) {
    const it = rawItems[i] || {};
    const sku = String(it.sku || `ITEM-${i + 1}`).trim();
    const qty = Number(it.qty);
    const unitPriceCents = Number(it.unitPriceCents);
    if (!Number.isInteger(qty) || qty <= 0 || !Number.isInteger(unitPriceCents) || unitPriceCents < 0) {
      return { ok: false, status: 400, code: 'INVALID_INVOICE_LINE', error: `Invalid invoice line item #${i + 1}` };
    }
    const lineTotalCents = qty * unitPriceCents;
    subtotalCents += lineTotalCents;
    items.push({
      sku,
      description: String(it.description || sku).trim(),
      qty,
      unitPriceCents,
      lineTotalCents,
    });
  }

  const taxCents = input.taxCents === undefined ? 0 : Number(input.taxCents);
  if (!Number.isInteger(taxCents) || taxCents < 0) {
    return { ok: false, status: 400, code: 'INVALID_TAX_CENTS', error: 'taxCents must be a non-negative integer' };
  }
  const totalCents = subtotalCents + taxCents;
  const now = new Date().toISOString();

  const invoice = {
    id: randomId('inv', 6),
    poNumber: po.poNumber,
    vendorId,
    vendorName: po.vendorName,
    invoiceNumber,
    normalizedInvoiceNumber: normInvNum,
    currency: po.currency,
    lineItems: items,
    subtotalCents,
    taxCents,
    totalCents,
    status: 'submitted',
    submittedBy: actorLabel(actor),
    submittedVia: input.submittedVia || 'api',
    notes: scrubSecretsDeep(String(input.notes || '')).value,
    submittedAt: now,
  };

  store.state.invoices.push(invoice);
  store.appendAudit({
    action: 'invoice.submitted',
    actor,
    resourceType: 'invoice',
    resourceId: invoice.id,
    details: { poNumber: po.poNumber, vendorId, invoiceNumber, totalCents },
  });

  if (input.autoMatch !== false) {
    const matchRes = runThreeWayMatch(store, invoice.id, {}, actor);
    return { ok: true, invoice, match: matchRes.match };
  }

  return { ok: true, invoice, match: null };
}

function runThreeWayMatch(store, invoiceId, options = {}, actor = 'system') {
  const invoice = store.state.invoices.find((i) => i.id === invoiceId);
  if (!invoice) {
    return { ok: false, status: 404, code: 'INVOICE_NOT_FOUND', error: `Invoice "${invoiceId}" not found` };
  }
  const po = store.state.purchaseOrders.find((p) => p.poNumber === invoice.poNumber);
  if (!po) {
    return { ok: false, status: 404, code: 'PO_NOT_FOUND', error: `PO "${invoice.poNumber}" not found` };
  }

  const priceTolerancePct = options.priceTolerancePct !== undefined
    ? Number(options.priceTolerancePct)
    : Number(po.priceTolerancePct ?? 2.0);
  const amountToleranceCents = options.amountToleranceCents !== undefined
    ? Number(options.amountToleranceCents)
    : Number(po.amountToleranceCents ?? 2500);
  const requireGoodsReceipt = options.requireGoodsReceipt !== undefined
    ? Boolean(options.requireGoodsReceipt)
    : po.requireGoodsReceipt !== false;

  const receivedBySku = getCumulativeReceivedBySku(store, po.poNumber);
  const poItemMap = new Map(po.lineItems.map((l) => [l.sku, l]));
  const variances = [];

  if (requireGoodsReceipt && store.state.goodsReceipts.filter((g) => g.poNumber === po.poNumber).length === 0) {
    variances.push({
      code: 'MISSING_GOODS_RECEIPT',
      sku: null,
      message: `PO ${po.poNumber} requires at least one Goods Receipt (GRN) before payment clearance`,
    });
  }

  for (const invItem of invoice.lineItems) {
    const poItem = poItemMap.get(invItem.sku);
    if (!poItem) {
      variances.push({
        code: 'UNKNOWN_LINE_SKU',
        sku: invItem.sku,
        message: `Invoiced SKU "${invItem.sku}" does not exist on PO ${po.poNumber}`,
      });
      continue;
    }

    if (invItem.qty > poItem.qty) {
      variances.push({
        code: 'QTY_EXCEEDS_PO',
        sku: invItem.sku,
        poQty: poItem.qty,
        invoicedQty: invItem.qty,
        message: `Invoiced qty (${invItem.qty}) exceeds PO qty (${poItem.qty}) for ${invItem.sku}`,
      });
    }

    if (requireGoodsReceipt) {
      const recQty = receivedBySku.get(invItem.sku) || 0;
      if (invItem.qty > recQty) {
        variances.push({
          code: 'QTY_EXCEEDS_RECEIPT',
          sku: invItem.sku,
          receivedQty: recQty,
          invoicedQty: invItem.qty,
          message: `Invoiced qty (${invItem.qty}) exceeds received qty (${recQty}) for ${invItem.sku}`,
        });
      }
    }

    const priceDeltaCents = invItem.unitPriceCents - poItem.unitPriceCents;
    const priceDeltaPct = poItem.unitPriceCents > 0
      ? Math.round((Math.abs(priceDeltaCents) / poItem.unitPriceCents) * 10000) / 100
      : (priceDeltaCents > 0 ? 100 : 0);
    if (priceDeltaCents > 0 && priceDeltaPct > priceTolerancePct) {
      variances.push({
        code: 'PRICE_TOLERANCE_EXCEEDED',
        sku: invItem.sku,
        poUnitPriceCents: poItem.unitPriceCents,
        invoicedUnitPriceCents: invItem.unitPriceCents,
        deltaCents: priceDeltaCents,
        deltaPct: priceDeltaPct,
        tolerancePct: priceTolerancePct,
        message: `Unit price variance +${priceDeltaPct}% exceeds tolerance ${priceTolerancePct}% for ${invItem.sku}`,
      });
    }
  }

  const totalVarianceCents = invoice.totalCents - po.totalCents;
  const totalVariancePct = po.totalCents > 0
    ? Math.round((Math.abs(totalVarianceCents) / po.totalCents) * 10000) / 100
    : 0;

  if (totalVarianceCents > amountToleranceCents && totalVariancePct > priceTolerancePct) {
    variances.push({
      code: 'TOTAL_TOLERANCE_EXCEEDED',
      sku: null,
      poTotalCents: po.totalCents,
      invoicedTotalCents: invoice.totalCents,
      totalVarianceCents,
      totalVariancePct,
      amountToleranceCents,
      message: `Invoice total exceeds PO total by ${totalVarianceCents} cents (+${totalVariancePct}%)`,
    });
  }

  const now = new Date().toISOString();
  const isClean = variances.length === 0;
  const matchId = randomId('mtc', 6);

  const matchCore = {
    matchId,
    poNumber: po.poNumber,
    invoiceId: invoice.id,
    invoiceNumber: invoice.invoiceNumber,
    vendorId: po.vendorId,
    department: po.department,
    costCenter: po.costCenter,
    poTotalCents: po.totalCents,
    invoicedTotalCents: invoice.totalCents,
    totalVarianceCents,
    totalVariancePct,
    priceTolerancePct,
    amountToleranceCents,
    variances,
    outcome: isClean ? 'matched_cleared' : 'variance_hold',
  };

  const certificate = isClean
    ? signEd25519Certificate('AFMT1', matchCore, store.state.signingKeys.active)
    : null;

  const match = {
    id: matchId,
    ...matchCore,
    status: isClean ? 'matched_cleared' : 'variance_hold',
    certificate,
    resolvedBy: null,
    resolutionNote: null,
    matchedAt: now,
    updatedAt: now,
  };

  store.state.matches.push(match);
  invoice.status = isClean ? 'matched_cleared' : 'variance_hold';
  if (isClean) {
    po.status = 'matched_cleared';
    po.updatedAt = now;
  }

  store.appendAudit({
    action: isClean ? 'match.cleared' : 'match.variance_hold',
    actor,
    resourceType: 'three_way_match',
    resourceId: match.id,
    details: {
      poNumber: po.poNumber,
      invoiceId: invoice.id,
      totalVarianceCents,
      varianceCount: variances.length,
    },
  });

  return { ok: true, match };
}

function resolveVarianceHold(store, matchId, rawInput, actor = 'system') {
  const match = store.state.matches.find((m) => m.id === matchId);
  if (!match) {
    return { ok: false, status: 404, code: 'MATCH_NOT_FOUND', error: `Match "${matchId}" not found` };
  }
  if (match.status !== 'variance_hold') {
    return { ok: false, status: 409, code: 'MATCH_NOT_ON_HOLD', error: `Match is in status "${match.status}"` };
  }

  const invoice = store.state.invoices.find((i) => i.id === match.invoiceId);
  const po = store.state.purchaseOrders.find((p) => p.poNumber === match.poNumber);

  const input = sanitizeObject(rawInput || {});
  const decision = String(input.decision || '').trim().toLowerCase();
  if (!['approve_exception', 'reject_invoice'].includes(decision)) {
    return { ok: false, status: 400, code: 'INVALID_RESOLUTION', error: 'decision must be "approve_exception" or "reject_invoice"' };
  }

  // Strict SoD: person who submitted the invoice cannot approve its variance exception
  if (decision === 'approve_exception' && invoice && actorLabel(actor).toLowerCase() === String(invoice.submittedBy || '').toLowerCase()) {
    return {
      ok: false,
      status: 409,
      code: 'SELF_APPROVAL_FORBIDDEN',
      error: 'Segregation of Duties violation: invoice submitter cannot approve their own variance exception',
    };
  }

  const now = new Date().toISOString();
  const note = scrubSecretsDeep(String(input.note || '')).value;

  if (decision === 'reject_invoice') {
    match.status = 'rejected';
    match.resolvedBy = actorLabel(actor);
    match.resolutionNote = note;
    match.updatedAt = now;
    if (invoice) invoice.status = 'rejected';
    store.appendAudit({
      action: 'match.variance_rejected',
      actor,
      resourceType: 'three_way_match',
      resourceId: match.id,
      details: { poNumber: match.poNumber, invoiceId: match.invoiceId, note },
    });
    return { ok: true, match };
  }

  const certPayload = {
    matchId: match.id,
    poNumber: match.poNumber,
    invoiceId: match.invoiceId,
    vendorId: match.vendorId,
    poTotalCents: match.poTotalCents,
    invoicedTotalCents: match.invoicedTotalCents,
    totalVarianceCents: match.totalVarianceCents,
    varianceOverrideApprovedBy: actorLabel(actor),
    varianceOverrideNote: note,
    outcome: 'matched_cleared_with_exception',
  };

  match.status = 'matched_cleared';
  match.outcome = 'matched_cleared_with_exception';
  match.resolvedBy = actorLabel(actor);
  match.resolutionNote = note;
  match.certificate = signEd25519Certificate('AFMT1', certPayload, store.state.signingKeys.active);
  match.updatedAt = now;

  if (invoice) invoice.status = 'matched_cleared';
  if (po) {
    po.status = 'matched_cleared';
    po.updatedAt = now;
  }

  store.appendAudit({
    action: 'match.variance_approved',
    actor,
    resourceType: 'three_way_match',
    resourceId: match.id,
    details: { poNumber: match.poNumber, invoiceId: match.invoiceId, totalVarianceCents: match.totalVarianceCents },
  });

  return { ok: true, match };
}

function evaluatePaymentGate(store, { poNumber = null, invoiceId = null, strictZeroVariance = false }) {
  if (store.state.workspaceFreeze?.frozen) {
    return {
      decision: 'BLOCK',
      httpStatus: 423,
      code: 'WORKSPACE_SPEND_FROZEN',
      reasons: [`Global spend freeze active: ${store.state.workspaceFreeze.reason || 'CFO freeze'}`],
    };
  }

  let match = null;
  let po = null;
  let invoice = null;

  if (invoiceId) {
    invoice = store.state.invoices.find((i) => i.id === invoiceId) || null;
    if (invoice) {
      po = store.state.purchaseOrders.find((p) => p.poNumber === invoice.poNumber) || null;
      match = store.state.matches.find((m) => m.invoiceId === invoice.id) || null;
    }
  } else if (poNumber) {
    po = store.state.purchaseOrders.find((p) => p.poNumber === poNumber || p.id === poNumber) || null;
    if (po) {
      const poMatches = store.state.matches.filter((m) => m.poNumber === po.poNumber);
      match = poMatches[poMatches.length - 1] || null;
      if (match) {
        invoice = store.state.invoices.find((i) => i.id === match.invoiceId) || null;
      }
    }
  }

  if (!po) {
    return {
      decision: 'BLOCK',
      httpStatus: 404,
      code: 'PO_NOT_FOUND',
      reasons: ['Purchase Order not found'],
    };
  }

  const budget = findBudget(store, { department: po.department, costCenter: po.costCenter, fiscalPeriod: po.fiscalPeriod });
  if (budget && budget.frozen) {
    return {
      decision: 'BLOCK',
      httpStatus: 423,
      code: 'BUDGET_FROZEN',
      reasons: [`Department budget ${budget.costCenter} is frozen: ${budget.freezeReason}`],
      poNumber: po.poNumber,
    };
  }

  if (po.status === 'voided') {
    return {
      decision: 'BLOCK',
      httpStatus: 409,
      code: 'PO_VOIDED',
      reasons: [`PO ${po.poNumber} has been voided`],
      poNumber: po.poNumber,
    };
  }

  if (!match) {
    return {
      decision: 'BLOCK',
      httpStatus: 409,
      code: 'NO_THREE_WAY_MATCH',
      reasons: [`PO ${po.poNumber} has no completed 3-way match yet`],
      poNumber: po.poNumber,
    };
  }

  if (match.status === 'variance_hold' || match.status === 'rejected') {
    return {
      decision: 'BLOCK',
      httpStatus: 409,
      code: 'PAYMENT_GATE_VARIANCE_BLOCKED',
      reasons: match.variances.map((v) => v.message).concat([`Match status is "${match.status}"`]),
      poNumber: po.poNumber,
      matchId: match.id,
    };
  }

  if (strictZeroVariance && match.totalVarianceCents !== 0) {
    return {
      decision: 'BLOCK',
      httpStatus: 409,
      code: 'STRICT_ZERO_VARIANCE_BLOCKED',
      reasons: [`Strict zero-variance gate blocked non-zero variance (${match.totalVarianceCents} cents)`],
      poNumber: po.poNumber,
      matchId: match.id,
    };
  }

  const hasWarning = match.totalVarianceCents !== 0 || match.outcome === 'matched_cleared_with_exception';
  return {
    decision: hasWarning ? 'WARN' : 'ALLOW',
    httpStatus: 200,
    code: hasWarning ? 'PAYMENT_CLEARED_WITH_VARIANCE' : 'PAYMENT_CLEARED',
    reasons: hasWarning ? ['Cleared within tolerance or CFO variance exception'] : ['Clean 3-way match with AFPO1 + AFMT1 certificates'],
    poNumber: po.poNumber,
    invoiceId: invoice ? invoice.id : null,
    matchId: match.id,
    invoicedTotalCents: match.invoicedTotalCents,
    poCertificateKid: po.certificate?.kid || null,
    matchCertificateKid: match.certificate?.kid || null,
    certificate: match.certificate,
  };
}

module.exports = {
  recordGoodsReceipt,
  getCumulativeReceivedBySku,
  submitVendorInvoice,
  runThreeWayMatch,
  resolveVarianceHold,
  evaluatePaymentGate,
};
