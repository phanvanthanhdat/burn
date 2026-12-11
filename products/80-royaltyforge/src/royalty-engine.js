'use strict';

const {
  randomId,
  toBigIntCents,
  actorLabel,
  appendAudit,
} = require('./security');
const { isCountryPermittedByAgreement, getLicensorWhtProfile } = require('./agreement-engine');

const FX_MICROS_SCALE = 1000000n;
const BPS_SCALE = 10000n;

function isPeriodLocked(state, agreementId, period) {
  return (state.statements || []).some(
    (s) => s.agreementId === agreementId && s.period === period && s.status === 'CERTIFIED'
  );
}

function convertToAgreementCents(amountCentsBig, fxRateMicrosBig) {
  // Exact BigInt half-up rounding: (amount * fxMicros + 500_000) / 1_000_000
  if (amountCentsBig === 0n) return 0n;
  const neg = amountCentsBig < 0n;
  const absVal = neg ? -amountCentsBig : amountCentsBig;
  const scaled = (absVal * fxRateMicrosBig + FX_MICROS_SCALE / 2n) / FX_MICROS_SCALE;
  return neg ? -scaled : scaled;
}

function mulBpsFloor(amountBig, bpsBig) {
  if (amountBig <= 0n || bpsBig <= 0n) return 0n;
  return (amountBig * bpsBig) / BPS_SCALE;
}

function mulBpsHalfUp(amountBig, bpsBig) {
  if (amountBig <= 0n || bpsBig <= 0n) return 0n;
  return (amountBig * bpsBig + BPS_SCALE / 2n) / BPS_SCALE;
}

/**
 * Exact BigInt progressive marginal tier calculation across cumulative sales base.
 * Computes royalty solely on the incremental delta [priorBase, priorBase + periodBase].
 */
function computeMarginalTierRoyalty(tiers, priorBaseBig, periodBaseBig) {
  if (periodBaseBig <= 0n) return { royaltyCents: 0n, breakdown: [], topRateBps: 0 };
  const sorted = [...tiers].sort((a, b) => a.minCents - b.minCents);
  const startBase = priorBaseBig;
  const endBase = priorBaseBig + periodBaseBig;
  let totalRoyalty = 0n;
  let topRateBps = sorted[0] ? sorted[0].rateBps : 0;
  const breakdown = [];

  for (let i = 0; i < sorted.length; i++) {
    const tier = sorted[i];
    const tMin = BigInt(tier.minCents);
    const isLast = i === sorted.length - 1;
    const tMax = (tier.maxCents === null || tier.maxCents === undefined || isLast) ? null : BigInt(tier.maxCents);

    const sliceStart = startBase > tMin ? startBase : tMin;
    const sliceEnd = tMax === null ? endBase : (endBase < tMax ? endBase : tMax);
    if (sliceEnd > sliceStart) {
      const sliceBase = sliceEnd - sliceStart;
      const tierRoyalty = mulBpsHalfUp(sliceBase, BigInt(tier.rateBps));
      totalRoyalty += tierRoyalty;
      topRateBps = tier.rateBps;
      breakdown.push({
        tierIndex: i + 1,
        minCents: Number(tMin),
        maxCents: tMax === null ? null : Number(tMax),
        rateBps: tier.rateBps,
        sliceBaseCents: Number(sliceBase),
        royaltyCents: Number(tierRoyalty),
      });
    }
  }
  return { royaltyCents: totalRoyalty, breakdown, topRateBps };
}

/**
 * Exact BigInt retroactive cliff tier calculation.
 * When cumulative base crosses a higher tier threshold, the ENTIRE cumulative base
 * is priced at the achieved tier's rate, minus already-earned cumulative royalties!
 */
function computeRetroactiveCliffRoyalty(tiers, priorBaseBig, periodBaseBig, priorGrossRoyaltyBig) {
  if (periodBaseBig <= 0n) return { royaltyCents: 0n, breakdown: [], topRateBps: 0 };
  const sorted = [...tiers].sort((a, b) => a.minCents - b.minCents);
  const cumulativeBase = priorBaseBig + periodBaseBig;
  let matched = sorted[0];
  let matchedIdx = 0;
  for (let i = 0; i < sorted.length; i++) {
    const tMin = BigInt(sorted[i].minCents);
    if (cumulativeBase >= tMin) {
      matched = sorted[i];
      matchedIdx = i;
    }
  }
  const cumulativeRoyaltyTarget = mulBpsHalfUp(cumulativeBase, BigInt(matched.rateBps));
  const incrementalRoyalty = cumulativeRoyaltyTarget > priorGrossRoyaltyBig
    ? cumulativeRoyaltyTarget - priorGrossRoyaltyBig
    : 0n;
  return {
    royaltyCents: incrementalRoyalty,
    topRateBps: matched.rateBps,
    cumulativeTargetCents: Number(cumulativeRoyaltyTarget),
    retroactiveCatchUpApplied: priorBaseBig > 0n && matchedIdx > 0,
    breakdown: [
      {
        tierIndex: matchedIdx + 1,
        minCents: matched.minCents,
        maxCents: matched.maxCents,
        rateBps: matched.rateBps,
        cumulativeBaseCents: Number(cumulativeBase),
        cumulativeTargetCents: Number(cumulativeRoyaltyTarget),
        priorAccruedCents: Number(priorGrossRoyaltyBig),
        royaltyCents: Number(incrementalRoyalty),
      },
    ],
  };
}

/**
 * Exact BigInt Largest-Remainder Co-Licensor Split Waterfall.
 * Guarantees sum(payee.netPayableCents) === totalCents with zero penny drift.
 */
function allocateSplitsExact(totalCentsBig, splits) {
  if (!Array.isArray(splits) || splits.length === 0) return [];
  if (totalCentsBig <= 0n) {
    return splits.map((s) => ({
      payeeId: s.payeeId,
      payeeName: s.payeeName,
      shareBps: s.shareBps,
      allocatedCents: 0,
    }));
  }
  const rows = splits.map((s, idx) => {
    const num = totalCentsBig * BigInt(s.shareBps);
    const floorVal = num / BPS_SCALE;
    const remainder = num % BPS_SCALE;
    return {
      idx,
      payeeId: s.payeeId,
      payeeName: s.payeeName,
      shareBps: s.shareBps,
      floorVal,
      remainder,
    };
  });
  let allocated = rows.reduce((acc, r) => acc + r.floorVal, 0n);
  let leftover = totalCentsBig - allocated;
  const byRem = [...rows].sort((a, b) => {
    if (b.remainder !== a.remainder) return b.remainder > a.remainder ? 1 : -1;
    return a.idx - b.idx;
  });
  for (let i = 0; i < byRem.length && leftover > 0n; i++) {
    byRem[i].floorVal += 1n;
    leftover -= 1n;
  }
  return rows.map((r) => ({
    payeeId: r.payeeId,
    payeeName: r.payeeName,
    shareBps: r.shareBps,
    allocatedCents: Number(r.floorVal),
  }));
}

function ingestSalesEvent(state, actor, input) {
  if (state.governance && state.governance.auditFreezeActive) {
    const err = new Error('Global Royalty Audit Freeze is active; sales ingestion blocked');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  const agreement = (state.agreements || []).find((a) => a.id === input.agreementId);
  if (!agreement) {
    const err = new Error(`Agreement not found: ${input.agreementId}`);
    err.status = 404;
    err.code = 'AGREEMENT_NOT_FOUND';
    throw err;
  }
  const period = String(input.period || '').trim();
  if (!/^\d{4}-(Q[1-4]|M(0[1-9]|1[0-2]))$/.test(period)) {
    const err = new Error('period must match YYYY-Q[1-4] or YYYY-M[01-12]');
    err.status = 400;
    err.code = 'INVALID_PERIOD_FORMAT';
    throw err;
  }
  if (isPeriodLocked(state, agreement.id, period)) {
    const err = new Error(`Period ${period} for agreement ${agreement.id} is already CERTIFIED and LOCKED`);
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }

  const externalSaleId = String(input.externalSaleId || randomId('extsale')).trim();
  const duplicate = (state.salesEvents || []).find(
    (e) => e.agreementId === agreement.id && e.externalSaleId === externalSaleId
  );
  if (duplicate) {
    const err = new Error(`Duplicate sales event externalSaleId: ${externalSaleId}`);
    err.status = 409;
    err.code = 'DUPLICATE_SALE_EVENT';
    throw err;
  }

  const grossOriginal = toBigIntCents(input.grossSalesCents ?? 0, 'grossSalesCents');
  const platformFeeOriginal = toBigIntCents(input.platformFeeCents ?? 0, 'platformFeeCents');
  const returnsOriginal = toBigIntCents(input.returnsCents ?? 0, 'returnsCents');
  const taxOriginal = toBigIntCents(input.taxCents ?? 0, 'taxCents');
  const freightOriginal = toBigIntCents(input.freightCents ?? 0, 'freightCents');
  const unitsSold = Number(input.unitsSold ?? 0);
  if (grossOriginal < 0n || platformFeeOriginal < 0n || returnsOriginal < 0n || taxOriginal < 0n || freightOriginal < 0n || !Number.isInteger(unitsSold) || unitsSold < 0) {
    const err = new Error('Sales amounts and unitsSold must be non-negative integers');
    err.status = 400;
    err.code = 'INVALID_SALES_AMOUNTS';
    throw err;
  }

  const fxRateMicros = BigInt(Number.isInteger(input.fxRateMicros) && input.fxRateMicros > 0 ? input.fxRateMicros : 1000000);
  const grossCents = convertToAgreementCents(grossOriginal, fxRateMicros);
  const rawDeductionsOriginal = platformFeeOriginal + returnsOriginal + taxOriginal + freightOriginal;
  const rawDeductionsCents = convertToAgreementCents(rawDeductionsOriginal, fxRateMicros);

  const maxAllowedDeductions = mulBpsFloor(grossCents, BigInt(agreement.maxDeductionCapBps));
  const cappedDeductionsCents = rawDeductionsCents > maxAllowedDeductions ? maxAllowedDeductions : rawDeductionsCents;
  const deductionCapTrimmedCents = rawDeductionsCents > maxAllowedDeductions ? rawDeductionsCents - maxAllowedDeductions : 0n;
  const netReceiptsCents = grossCents > cappedDeductionsCents ? grossCents - cappedDeductionsCents : 0n;

  const saleCountry = String(input.country || 'US').toUpperCase();
  const channel = String(input.channel || 'DIRECT').toUpperCase();
  const saleDate = input.saleDate || new Date().toISOString().slice(0, 10);

  const complianceFlags = [];
  if (!isCountryPermittedByAgreement(agreement, saleCountry)) {
    complianceFlags.push('UNAUTHORIZED_TERRITORY');
  }
  if (Array.isArray(agreement.channels) && agreement.channels.length > 0 && !agreement.channels.includes(channel)) {
    complianceFlags.push('UNAUTHORIZED_CHANNEL');
  }
  const saleTs = Date.parse(saleDate);
  const effFromTs = Date.parse(agreement.effectiveFrom);
  const effToTs = Date.parse(agreement.effectiveTo);
  if (Number.isFinite(saleTs) && Number.isFinite(effFromTs) && Number.isFinite(effToTs)) {
    if (saleTs < effFromTs || saleTs > effToTs) {
      complianceFlags.push('OUT_OF_TERM_SALE');
    }
  }
  if (deductionCapTrimmedCents > 0n) {
    complianceFlags.push('DEDUCTION_CAP_ENFORCED');
  }

  const sale = {
    id: input.id || randomId('sale'),
    externalSaleId,
    agreementId: agreement.id,
    licensorId: agreement.licensorId,
    period,
    saleDate,
    sku: String(input.sku || 'DEFAULT-SKU').trim(),
    country: saleCountry,
    channel,
    sourceCurrency: String(input.sourceCurrency || agreement.currency).toUpperCase(),
    agreementCurrency: agreement.currency,
    fxRateMicros: Number(fxRateMicros),
    unitsSold,
    grossOriginalCents: Number(grossOriginal),
    grossSalesCents: Number(grossCents),
    rawDeductionsCents: Number(rawDeductionsCents),
    cappedDeductionsCents: Number(cappedDeductionsCents),
    deductionCapTrimmedCents: Number(deductionCapTrimmedCents),
    netReceiptsCents: Number(netReceiptsCents),
    complianceFlags,
    ingestedBy: actorLabel(actor),
    ingestedAt: new Date().toISOString(),
  };

  if (!Array.isArray(state.salesEvents)) state.salesEvents = [];
  state.salesEvents.push(sale);
  appendAudit(state, {
    action: 'sales.ingested',
    actor,
    licensorId: agreement.licensorId,
    targetId: sale.id,
    details: {
      agreementId: agreement.id,
      period,
      country: saleCountry,
      channel,
      netReceiptsCents: sale.netReceiptsCents,
      complianceFlags,
    },
  });
  return sale;
}

/**
 * Computes full royalty preview/calculation for an agreement in a period.
 * Does NOT mutate state balances (state mutation occurs atomically on Statement Certification).
 */
function calculatePeriodRoyalty(state, agreementId, period, options = {}) {
  const agreement = (state.agreements || []).find((a) => a.id === agreementId);
  if (!agreement) {
    const err = new Error(`Agreement not found: ${agreementId}`);
    err.status = 404;
    err.code = 'AGREEMENT_NOT_FOUND';
    throw err;
  }
  const licensor = (state.licensors || []).find((l) => l.id === agreement.licensorId);
  if (!licensor) {
    const err = new Error(`Licensor not found: ${agreement.licensorId}`);
    err.status = 404;
    err.code = 'LICENSOR_NOT_FOUND';
    throw err;
  }

  const periodSales = (state.salesEvents || []).filter(
    (s) => s.agreementId === agreementId && s.period === period
  );
  const priorCertifiedStatements = (state.statements || [])
    .filter((st) => st.agreementId === agreementId && st.status === 'CERTIFIED' && st.period < period)
    .sort((a, b) => a.period.localeCompare(b.period));

  let grossSalesBig = 0n;
  let rawDeductionsBig = 0n;
  let cappedDeductionsBig = 0n;
  let deductionTrimmedBig = 0n;
  let netReceiptsBig = 0n;
  let unitsSoldTotal = 0;
  const breachFlags = new Set();

  for (const s of periodSales) {
    grossSalesBig += BigInt(s.grossSalesCents);
    rawDeductionsBig += BigInt(s.rawDeductionsCents);
    cappedDeductionsBig += BigInt(s.cappedDeductionsCents);
    deductionTrimmedBig += BigInt(s.deductionCapTrimmedCents || 0);
    netReceiptsBig += BigInt(s.netReceiptsCents);
    unitsSoldTotal += Number(s.unitsSold || 0);
    for (const f of s.complianceFlags || []) {
      if (f === 'UNAUTHORIZED_TERRITORY' || f === 'UNAUTHORIZED_CHANNEL' || f === 'OUT_OF_TERM_SALE') {
        breachFlags.add(f);
      }
    }
  }

  const priorBaseBig = priorCertifiedStatements.reduce((acc, st) => acc + BigInt(st.royaltyBaseCents || 0), 0n);
  const priorGrossRoyaltyBig = priorCertifiedStatements.reduce((acc, st) => acc + BigInt(st.grossRoyaltyCents || 0), 0n);

  let royaltyBaseBig = 0n;
  let grossRoyaltyBig = 0n;
  let tierBreakdown = [];
  let effectiveRateBps = 0;

  if (agreement.calculationBasis === 'PER_UNIT_FIXED') {
    royaltyBaseBig = BigInt(unitsSoldTotal);
    grossRoyaltyBig = BigInt(unitsSoldTotal) * BigInt(agreement.perUnitRateCents);
    tierBreakdown = [
      {
        tierIndex: 1,
        basis: 'PER_UNIT_FIXED',
        unitsSold: unitsSoldTotal,
        perUnitRateCents: agreement.perUnitRateCents,
        royaltyCents: Number(grossRoyaltyBig),
      },
    ];
  } else {
    royaltyBaseBig = agreement.calculationBasis === 'GROSS_SALES' ? grossSalesBig : netReceiptsBig;
    if (agreement.tierMode === 'RETROACTIVE_CLIFF') {
      const calc = computeRetroactiveCliffRoyalty(agreement.tiers, priorBaseBig, royaltyBaseBig, priorGrossRoyaltyBig);
      grossRoyaltyBig = calc.royaltyCents;
      tierBreakdown = calc.breakdown;
      effectiveRateBps = calc.topRateBps;
    } else if (agreement.tierMode === 'FLAT') {
      const flatRate = agreement.tiers[0] ? agreement.tiers[0].rateBps : 0;
      grossRoyaltyBig = mulBpsHalfUp(royaltyBaseBig, BigInt(flatRate));
      effectiveRateBps = flatRate;
      tierBreakdown = [
        {
          tierIndex: 1,
          rateBps: flatRate,
          sliceBaseCents: Number(royaltyBaseBig),
          royaltyCents: Number(grossRoyaltyBig),
        },
      ];
    } else {
      const calc = computeMarginalTierRoyalty(agreement.tiers, priorBaseBig, royaltyBaseBig);
      grossRoyaltyBig = calc.royaltyCents;
      tierBreakdown = calc.breakdown;
      effectiveRateBps = calc.topRateBps;
    }
  }

  // Reserve for Returns holdback and release of matured reserves
  const reserveHeldBig = mulBpsFloor(grossRoyaltyBig, BigInt(agreement.reserveForReturnsBps || 0));
  const holdPeriods = Number(agreement.reserveHoldPeriods || 2);
  let reserveReleasedBig = 0n;
  const releasedFromStatementIds = [];
  if (priorCertifiedStatements.length >= holdPeriods) {
    const eligibleIdx = priorCertifiedStatements.length - holdPeriods;
    const maturing = priorCertifiedStatements[eligibleIdx];
    if (maturing && !maturing.reserveReleased && Number(maturing.reserveHeldCents || 0) > 0) {
      reserveReleasedBig = BigInt(maturing.reserveHeldCents);
      releasedFromStatementIds.push(maturing.id);
    }
  }

  const netRoyaltyBeforeRecoupBig = grossRoyaltyBig - reserveHeldBig + reserveReleasedBig;

  // Minimum Guarantee (MG) Shortfall True-Up (when annual/term true-up triggered)
  const isAnnualTrueUp = Boolean(options.isAnnualTrueUp);
  const cumulativeEarnedIncludingPeriod = priorGrossRoyaltyBig + grossRoyaltyBig;
  const mgTargetBig = BigInt(agreement.minimumGuaranteeCents || 0);
  let mgShortfallBig = 0n;
  if (isAnnualTrueUp && mgTargetBig > cumulativeEarnedIncludingPeriod) {
    mgShortfallBig = mgTargetBig - cumulativeEarnedIncludingPeriod;
  }

  // Advance Recoupment (Own Advance + Opt-In Cross-Collateralization Pool)
  const recoupEligibleBig = netRoyaltyBeforeRecoupBig > 0n
    ? mulBpsFloor(netRoyaltyBeforeRecoupBig, BigInt(agreement.recoupmentRateBps ?? 10000))
    : 0n;

  const ownUnrecoupedOpeningBig = BigInt(agreement.unrecoupedAdvanceCents || 0);
  const ownRecoupedBig = recoupEligibleBig < ownUnrecoupedOpeningBig ? recoupEligibleBig : ownUnrecoupedOpeningBig;
  const ownUnrecoupedClosingBig = ownUnrecoupedOpeningBig - ownRecoupedBig;

  let remainingRecoupCapacity = recoupEligibleBig - ownRecoupedBig;
  const crossRecoupmentAllocations = [];
  let crossRecoupedTotalBig = 0n;

  if (agreement.crossCollateralAllowed && agreement.crossCollateralGroupId && remainingRecoupCapacity > 0n) {
    const siblings = (state.agreements || [])
      .filter(
        (a) =>
          a.id !== agreement.id &&
          a.licensorId === agreement.licensorId &&
          a.crossCollateralAllowed &&
          a.crossCollateralGroupId === agreement.crossCollateralGroupId &&
          BigInt(a.unrecoupedAdvanceCents || 0) > 0n
      )
      .sort((a, b) => a.id.localeCompare(b.id));

    for (const sib of siblings) {
      if (remainingRecoupCapacity <= 0n) break;
      const sibUnrec = BigInt(sib.unrecoupedAdvanceCents || 0);
      const take = remainingRecoupCapacity < sibUnrec ? remainingRecoupCapacity : sibUnrec;
      crossRecoupedTotalBig += take;
      remainingRecoupCapacity -= take;
      crossRecoupmentAllocations.push({
        siblingAgreementId: sib.id,
        siblingTitle: sib.title,
        recoupedCents: Number(take),
        remainingAfterCents: Number(sibUnrec - take),
      });
    }
  }

  const totalRecoupedBig = ownRecoupedBig + crossRecoupedTotalBig;
  const preTaxPayableBig = (netRoyaltyBeforeRecoupBig - totalRecoupedBig) + mgShortfallBig;
  const positivePreTaxBig = preTaxPayableBig > 0n ? preTaxPayableBig : 0n;

  // Multi-Territory Withholding Tax (WHT)
  const whtProfile = getLicensorWhtProfile(licensor, options.asOfIso || new Date().toISOString());
  const whtCentsBig = mulBpsHalfUp(positivePreTaxBig, BigInt(whtProfile.whtRateBps));
  const netPayableBig = positivePreTaxBig - whtCentsBig;

  // Exact BigInt Co-Licensor Split Waterfall
  const splitWaterfall = allocateSplitsExact(netPayableBig, agreement.splits);

  return {
    agreementId: agreement.id,
    agreementTitle: agreement.title,
    licensorId: licensor.id,
    licensorName: licensor.legalName,
    currency: agreement.currency,
    period,
    calculationBasis: agreement.calculationBasis,
    tierMode: agreement.tierMode,
    salesCount: periodSales.length,
    unitsSold: unitsSoldTotal,
    grossSalesCents: Number(grossSalesBig),
    rawDeductionsCents: Number(rawDeductionsBig),
    cappedDeductionsCents: Number(cappedDeductionsBig),
    deductionCapTrimmedCents: Number(deductionTrimmedBig),
    netReceiptsCents: Number(netReceiptsBig),
    priorCumulativeBaseCents: Number(priorBaseBig),
    royaltyBaseCents: Number(royaltyBaseBig),
    effectiveRateBps,
    grossRoyaltyCents: Number(grossRoyaltyBig),
    tierBreakdown,
    reserveHeldCents: Number(reserveHeldBig),
    reserveReleasedCents: Number(reserveReleasedBig),
    releasedFromStatementIds,
    isAnnualTrueUp,
    minimumGuaranteeCents: agreement.minimumGuaranteeCents,
    cumulativeEarnedRoyaltyCents: Number(cumulativeEarnedIncludingPeriod),
    mgShortfallCents: Number(mgShortfallBig),
    openingUnrecoupedAdvanceCents: Number(ownUnrecoupedOpeningBig),
    ownRecoupedCents: Number(ownRecoupedBig),
    crossRecoupedCents: Number(crossRecoupedTotalBig),
    crossRecoupmentAllocations,
    totalRecoupedCents: Number(totalRecoupedBig),
    closingUnrecoupedAdvanceCents: Number(ownUnrecoupedClosingBig),
    preTaxPayableCents: Number(positivePreTaxBig),
    whtProfile,
    whtRateBps: whtProfile.whtRateBps,
    whtWithheldCents: Number(whtCentsBig),
    netPayableCents: Number(netPayableBig),
    splitWaterfall,
    complianceBreaches: Array.from(breachFlags),
  };
}

module.exports = {
  isPeriodLocked,
  convertToAgreementCents,
  computeMarginalTierRoyalty,
  computeRetroactiveCliffRoyalty,
  allocateSplitsExact,
  ingestSalesEvent,
  calculatePeriodRoyalty,
};
