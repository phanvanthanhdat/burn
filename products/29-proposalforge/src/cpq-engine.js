'use strict';

const { randomId, sanitizeObject } = require('./security');
const { normalizeVolumeTiers, VALID_BILLING_CYCLES } = require('./catalog-engine');

function resolveVolumeDiscountBps(volumeTiers = [], qty = 1) {
  if (!Array.isArray(volumeTiers) || volumeTiers.length === 0) return 0;
  let best = 0;
  for (const tier of volumeTiers) {
    if (qty >= Number(tier.minQty || 0) && Number(tier.discountBps || 0) > best) {
      best = Number(tier.discountBps);
    }
  }
  return Math.max(0, Math.min(9000, Math.round(best)));
}

function normalizeLineItem(rawLine, catalog = [], idx = 0) {
  const line = sanitizeObject(rawLine || {});
  const cat = line.catalogId ? catalog.find((c) => c.id === line.catalogId) : (line.sku ? catalog.find((c) => c.sku === line.sku) : null);

  const name = String(line.name || (cat ? cat.name : '') || `Item ${idx + 1}`).trim();
  const billingCycle = VALID_BILLING_CYCLES.has(line.billingCycle)
    ? line.billingCycle
    : (cat ? cat.billingCycle : 'monthly');
  const minQty = Math.max(1, Math.floor(Number(line.minQty ?? (cat ? cat.minQty : 1))));
  const maxQty = Math.max(minQty, Math.floor(Number(line.maxQty ?? (cat ? cat.maxQty : 1000))));
  const rawQty = Math.floor(Number(line.qty ?? (cat ? cat.defaultQty : 1)));
  const qty = Math.min(maxQty, Math.max(minQty, Number.isFinite(rawQty) ? rawQty : minQty));
  const unitPriceCents = Math.max(0, Math.round(Number(line.unitPriceCents ?? (cat ? cat.unitPriceCents : 0))));
  const unitCostCents = Math.max(0, Math.round(Number(line.unitCostCents ?? (cat ? cat.unitCostCents : 0))));
  const lineDiscountBps = Math.max(0, Math.min(9000, Math.round(Number(line.lineDiscountBps ?? 0))));
  const volumeTiers = normalizeVolumeTiers(line.volumeTiers !== undefined ? line.volumeTiers : (cat ? cat.volumeTiers : []));
  const optional = Boolean(line.optional ?? (cat ? cat.allowOptional : false));
  const selected = optional ? (line.selected !== undefined ? Boolean(line.selected) : false) : true;
  const editableQty = Boolean(line.editableQty ?? (cat ? cat.editableQty : false));

  return {
    id: String(line.id || randomId('li')),
    catalogId: cat ? cat.id : (line.catalogId || null),
    sku: String(line.sku || (cat ? cat.sku : `CUSTOM-${idx + 1}`)).trim().toUpperCase(),
    name,
    description: String(line.description ?? (cat ? cat.description : '')).trim(),
    billingCycle,
    unitLabel: String(line.unitLabel || (cat ? cat.unitLabel : 'unit')).trim(),
    unitPriceCents,
    unitCostCents,
    qty,
    minQty,
    maxQty,
    editableQty,
    optional,
    selected,
    lineDiscountBps,
    volumeTiers
  };
}

function normalizePricingOptions(rawOptions = [], catalog = []) {
  if (!Array.isArray(rawOptions) || rawOptions.length === 0) {
    throw Object.assign(new Error('At least one pricing option with items is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }
  return rawOptions.map((opt, idx) => {
    const clean = sanitizeObject(opt || {});
    const items = Array.isArray(clean.items) ? clean.items.map((li, i) => normalizeLineItem(li, catalog, i)) : [];
    if (items.length === 0) {
      throw Object.assign(new Error(`Pricing option #${idx + 1} must contain at least one line item`), { statusCode: 400, code: 'VALIDATION_ERROR' });
    }
    return {
      id: String(clean.id || `opt_${idx + 1}`),
      name: String(clean.name || `Option ${idx + 1}`).trim(),
      badge: String(clean.badge || '').trim(),
      summary: String(clean.summary || '').trim(),
      recommended: Boolean(clean.recommended),
      discountBps: Math.max(0, Math.min(9000, Math.round(Number(clean.discountBps || 0)))),
      discountCents: Math.max(0, Math.round(Number(clean.discountCents || 0))),
      items
    };
  });
}

function computeOptionTotals(option, { contractTermMonths = 12, taxBps = 0 } = {}) {
  const term = Math.max(1, Math.min(60, Math.floor(Number(contractTermMonths || 12))));
  const taxRateBps = Math.max(0, Math.min(5000, Math.round(Number(taxBps || 0))));

  let listOneTimeCents = 0;
  let listMonthlyCents = 0;
  let listAnnualCents = 0;

  let netOneTimeCents = 0;
  let netMonthlyCents = 0;
  let netAnnualCents = 0;

  let totalCostCents = 0;
  let optionalAvailableCount = 0;
  let optionalSelectedCount = 0;
  let maxEffectiveLineDiscountBps = 0;

  const computedItems = (option.items || []).map((item) => {
    if (item.optional) optionalAvailableCount += 1;
    const isIncluded = !item.optional || Boolean(item.selected);
    if (item.optional && isIncluded) optionalSelectedCount += 1;

    const volumeDiscountBps = resolveVolumeDiscountBps(item.volumeTiers, item.qty);
    const effectiveDiscountBps = Math.min(9000, Math.max(volumeDiscountBps, Number(item.lineDiscountBps || 0)));

    const listPeriodCents = item.unitPriceCents * item.qty;
    const discountAmountCents = Math.round((listPeriodCents * effectiveDiscountBps) / 10000);
    const netPeriodCents = Math.max(0, listPeriodCents - discountAmountCents);

    let termMultiplier = 1;
    if (item.billingCycle === 'monthly') termMultiplier = term;
    else if (item.billingCycle === 'annual') termMultiplier = term / 12;

    const listContractCents = Math.round(listPeriodCents * termMultiplier);
    const netContractCents = Math.round(netPeriodCents * termMultiplier);
    const lineCostCents = Math.round(item.unitCostCents * item.qty * termMultiplier);

    if (isIncluded) {
      if (effectiveDiscountBps > maxEffectiveLineDiscountBps) {
        maxEffectiveLineDiscountBps = effectiveDiscountBps;
      }
      if (item.billingCycle === 'one_time') {
        listOneTimeCents += listPeriodCents;
        netOneTimeCents += netPeriodCents;
      } else if (item.billingCycle === 'monthly') {
        listMonthlyCents += listPeriodCents;
        netMonthlyCents += netPeriodCents;
      } else {
        listAnnualCents += listPeriodCents;
        netAnnualCents += netPeriodCents;
      }
      totalCostCents += lineCostCents;
    }

    return {
      ...item,
      included: isIncluded,
      volumeDiscountBps,
      effectiveDiscountBps,
      listPeriodCents,
      discountAmountCents,
      netPeriodCents,
      listContractCents,
      netContractCents,
      lineCostCents
    };
  });

  const preQuoteListTcvCents = Math.round(listOneTimeCents + listMonthlyCents * term + (listAnnualCents * term) / 12);
  const preQuoteNetTcvCents = Math.round(netOneTimeCents + netMonthlyCents * term + (netAnnualCents * term) / 12);

  const optionPctDiscountCents = Math.round((preQuoteNetTcvCents * Number(option.discountBps || 0)) / 10000);
  const optionFlatDiscountCents = Math.min(Math.max(0, preQuoteNetTcvCents - optionPctDiscountCents), Math.round(Number(option.discountCents || 0)));
  const optionDiscountTotalCents = optionPctDiscountCents + optionFlatDiscountCents;

  const subtotalTcvCents = Math.max(0, preQuoteNetTcvCents - optionDiscountTotalCents);
  const totalDiscountCents = Math.max(0, preQuoteListTcvCents - subtotalTcvCents);
  const effectiveTotalDiscountBps = preQuoteListTcvCents > 0
    ? Math.round((totalDiscountCents * 10000) / preQuoteListTcvCents)
    : 0;

  const taxCents = Math.round((subtotalTcvCents * taxRateBps) / 10000);
  const grandTotalTcvCents = subtotalTcvCents + taxCents;

  // Monthly Recurring Revenue & Annual Contract Value (net of quote-level discount ratio)
  const quoteScale = preQuoteNetTcvCents > 0 ? subtotalTcvCents / preQuoteNetTcvCents : 1;
  const mrrCents = Math.round((netMonthlyCents + netAnnualCents / 12) * quoteScale);
  const arrCents = Math.round(mrrCents * 12);
  const oneTimeNetCents = Math.round(netOneTimeCents * quoteScale);
  const acvCents = Math.round((subtotalTcvCents * Math.min(12, term)) / term);

  const grossProfitCents = subtotalTcvCents - totalCostCents;
  const marginBps = subtotalTcvCents > 0 ? Math.round((grossProfitCents * 10000) / subtotalTcvCents) : 0;

  return {
    optionId: option.id,
    name: option.name,
    badge: option.badge,
    summary: option.summary,
    recommended: option.recommended,
    discountBps: Number(option.discountBps || 0),
    discountCents: Number(option.discountCents || 0),
    contractTermMonths: term,
    taxBps: taxRateBps,
    listTcvCents: preQuoteListTcvCents,
    lineDiscountCents: Math.max(0, preQuoteListTcvCents - preQuoteNetTcvCents),
    optionDiscountCents: optionDiscountTotalCents,
    totalDiscountCents,
    effectiveTotalDiscountBps,
    maxEffectiveLineDiscountBps,
    subtotalTcvCents,
    taxCents,
    grandTotalTcvCents,
    oneTimeNetCents,
    mrrCents,
    arrCents,
    acvCents,
    optionalAvailableCount,
    optionalSelectedCount,
    // Internal-only margin telemetry (strictly stripped for Buyer Deal Room)
    totalCostCents,
    grossProfitCents,
    marginBps,
    marginPct: Number((marginBps / 100).toFixed(2)),
    items: computedItems
  };
}

function evaluateProposalPricing(proposal, workspaceSettings = {}) {
  const marginFloorBps = Number(workspaceSettings.marginFloorBps ?? 3500);
  const maxRepDiscountBps = Number(workspaceSettings.maxRepDiscountBps ?? 1500);

  const options = (proposal.pricingOptions || []).map((opt) =>
    computeOptionTotals(opt, {
      contractTermMonths: proposal.contractTermMonths,
      taxBps: proposal.taxBps
    })
  );

  const activeOption = options.find((o) => o.optionId === proposal.selectedOptionId) || options[0] || null;
  const approvalReasons = [];
  if (activeOption) {
    if (activeOption.subtotalTcvCents > 0 && activeOption.marginBps < marginFloorBps) {
      approvalReasons.push({
        code: 'MARGIN_BELOW_FLOOR',
        message: `Gross margin ${(activeOption.marginBps / 100).toFixed(2)}% is below workspace floor ${(marginFloorBps / 100).toFixed(2)}%`,
        actualBps: activeOption.marginBps,
        thresholdBps: marginFloorBps
      });
    }
    if (activeOption.effectiveTotalDiscountBps > maxRepDiscountBps) {
      approvalReasons.push({
        code: 'DISCOUNT_EXCEEDS_REP_LIMIT',
        message: `Effective discount ${(activeOption.effectiveTotalDiscountBps / 100).toFixed(2)}% exceeds rep limit ${(maxRepDiscountBps / 100).toFixed(2)}%`,
        actualBps: activeOption.effectiveTotalDiscountBps,
        thresholdBps: maxRepDiscountBps
      });
    }
  }

  return {
    selectedOptionId: activeOption ? activeOption.optionId : null,
    currency: proposal.currency || 'USD',
    contractTermMonths: proposal.contractTermMonths || 12,
    taxBps: proposal.taxBps || 0,
    options,
    active: activeOption,
    guardrails: {
      marginFloorBps,
      maxRepDiscountBps,
      requiresApproval: approvalReasons.length > 0,
      approvalReasons
    }
  };
}

function toBuyerSafeOption(computedOption) {
  return {
    optionId: computedOption.optionId,
    name: computedOption.name,
    badge: computedOption.badge,
    summary: computedOption.summary,
    recommended: computedOption.recommended,
    discountBps: computedOption.discountBps,
    discountCents: computedOption.discountCents,
    contractTermMonths: computedOption.contractTermMonths,
    taxBps: computedOption.taxBps,
    listTcvCents: computedOption.listTcvCents,
    lineDiscountCents: computedOption.lineDiscountCents,
    optionDiscountCents: computedOption.optionDiscountCents,
    totalDiscountCents: computedOption.totalDiscountCents,
    effectiveTotalDiscountBps: computedOption.effectiveTotalDiscountBps,
    subtotalTcvCents: computedOption.subtotalTcvCents,
    taxCents: computedOption.taxCents,
    grandTotalTcvCents: computedOption.grandTotalTcvCents,
    oneTimeNetCents: computedOption.oneTimeNetCents,
    mrrCents: computedOption.mrrCents,
    arrCents: computedOption.arrCents,
    acvCents: computedOption.acvCents,
    optionalAvailableCount: computedOption.optionalAvailableCount,
    optionalSelectedCount: computedOption.optionalSelectedCount,
    items: (computedOption.items || []).map((li) => ({
      id: li.id,
      sku: li.sku,
      name: li.name,
      description: li.description,
      billingCycle: li.billingCycle,
      unitLabel: li.unitLabel,
      unitPriceCents: li.unitPriceCents,
      qty: li.qty,
      minQty: li.minQty,
      maxQty: li.maxQty,
      editableQty: li.editableQty,
      optional: li.optional,
      selected: li.selected,
      included: li.included,
      volumeDiscountBps: li.volumeDiscountBps,
      effectiveDiscountBps: li.effectiveDiscountBps,
      listPeriodCents: li.listPeriodCents,
      discountAmountCents: li.discountAmountCents,
      netPeriodCents: li.netPeriodCents,
      listContractCents: li.listContractCents,
      netContractCents: li.netContractCents,
      volumeTiers: li.volumeTiers
    }))
  };
}

function toBuyerSafePricing(evaluatedPricing) {
  const safeOptions = (evaluatedPricing.options || []).map(toBuyerSafeOption);
  const safeActive = safeOptions.find((o) => o.optionId === evaluatedPricing.selectedOptionId) || safeOptions[0] || null;
  return {
    selectedOptionId: evaluatedPricing.selectedOptionId,
    currency: evaluatedPricing.currency,
    contractTermMonths: evaluatedPricing.contractTermMonths,
    taxBps: evaluatedPricing.taxBps,
    options: safeOptions,
    active: safeActive
  };
}

module.exports = {
  resolveVolumeDiscountBps,
  normalizeLineItem,
  normalizePricingOptions,
  computeOptionTotals,
  evaluateProposalPricing,
  toBuyerSafeOption,
  toBuyerSafePricing
};
