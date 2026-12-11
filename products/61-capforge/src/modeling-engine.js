'use strict';

const {
  randomId,
  signCertificate,
  actorLabel,
} = require('./security');
const {
  assertPositiveInt,
  parseIsoDate,
  checkNotFrozen,
  calculateVestingStatus,
  allocateBpsExact,
  buildCapTableSummary,
} = require('./equity-engine');

const VALID_CONVERTIBLE_TYPES = new Set(['post_money_safe', 'pre_money_safe', 'convertible_note']);

// --- Static Financing / Round Policy Linter ---
function lintFinancingRound(spec) {
  const errors = [];
  const warnings = [];
  if (!spec || typeof spec !== 'object') {
    return { valid: false, errors: ['Round specification object is required'], warnings: [] };
  }

  const roundName = String(spec.roundName || '').trim();
  if (roundName.length < 2) {
    errors.push('roundName (>= 2 chars) is required');
  }
  const preMoney = Number(spec.preMoneyValuationCents);
  const newMoney = Number(spec.newMoneyCents);
  if (!Number.isInteger(preMoney) || preMoney <= 0) {
    errors.push('preMoneyValuationCents must be a positive integer');
  }
  if (!Number.isInteger(newMoney) || newMoney <= 0) {
    errors.push('newMoneyCents must be a positive integer');
  }

  const targetPoolBps = Number(spec.targetPostMoneyOptionPoolBps ?? 1000);
  if (!Number.isInteger(targetPoolBps) || targetPoolBps < 0 || targetPoolBps > 5000) {
    errors.push('targetPostMoneyOptionPoolBps must be an integer between 0 and 5000 (0% to 50%)');
  } else if (targetPoolBps > 2000) {
    warnings.push(`Option pool target (${(targetPoolBps / 100).toFixed(2)}%) exceeds typical 10%–20% Series A benchmark`);
  }

  if (Number.isInteger(preMoney) && Number.isInteger(newMoney) && preMoney > 0 && newMoney > 0) {
    const dilutionBps = Math.round((newMoney * 10000) / (preMoney + newMoney));
    if (dilutionBps > 3500) {
      warnings.push(`High primary investor dilution (${(dilutionBps / 100).toFixed(2)}% > 35%)`);
    }
  }

  if (Array.isArray(spec.convertibles)) {
    for (const c of spec.convertibles) {
      if (!VALID_CONVERTIBLE_TYPES.has(String(c.instrumentType || ''))) {
        errors.push(`Unsupported convertible instrumentType: ${c.instrumentType}`);
      }
      if (!Number.isInteger(Number(c.principalCents)) || Number(c.principalCents) <= 0) {
        errors.push(`Convertible ${c.name || 'unnamed'} requires positive integer principalCents`);
      }
      if (c.discountBps !== undefined && (Number(c.discountBps) < 0 || Number(c.discountBps) > 5000)) {
        errors.push(`Convertible ${c.name || 'unnamed'} discountBps must be 0..5000`);
      }
      if (c.valuationCapCents && Number.isInteger(preMoney) && Number(c.valuationCapCents) > preMoney) {
        warnings.push(`Convertible ${c.name || 'unnamed'} valuation cap exceeds round pre-money valuation`);
      }
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
  };
}

// --- Register SAFE / Convertible Note ---
function registerConvertible(store, spec, actor = 'system') {
  checkNotFrozen(store);
  const stakeholder = store.state.stakeholders.find((s) => s.id === spec.stakeholderId);
  if (!stakeholder) {
    const err = new Error('Stakeholder not found for convertible instrument');
    err.statusCode = 404;
    err.code = 'STAKEHOLDER_NOT_FOUND';
    throw err;
  }
  const instrumentType = String(spec.instrumentType || 'post_money_safe').toLowerCase();
  if (!VALID_CONVERTIBLE_TYPES.has(instrumentType)) {
    const err = new Error(`Invalid instrumentType: ${instrumentType}`);
    err.statusCode = 400;
    err.code = 'INVALID_CONVERTIBLE_TYPE';
    throw err;
  }
  const principalCents = assertPositiveInt(spec.principalCents, 'principalCents');
  const valuationCapCents = spec.valuationCapCents ? assertPositiveInt(spec.valuationCapCents, 'valuationCapCents') : null;
  const discountBps = assertPositiveInt(spec.discountBps ?? 0, 'discountBps', true);
  if (discountBps > 5000) {
    const err = new Error('discountBps cannot exceed 5000 (50%)');
    err.statusCode = 400;
    err.code = 'INVALID_DISCOUNT_BPS';
    throw err;
  }
  if (!valuationCapCents && discountBps === 0 && !spec.mfn) {
    const err = new Error('Convertible instrument must specify valuationCapCents, discountBps, or mfn=true');
    err.statusCode = 400;
    err.code = 'MISSING_CONVERSION_TERMS';
    throw err;
  }
  const interestRateBps = instrumentType === 'convertible_note'
    ? assertPositiveInt(spec.interestRateBps ?? 500, 'interestRateBps', true)
    : 0;
  const issueDate = parseIsoDate(spec.issueDate || new Date().toISOString()).toISOString();
  const maturityDate = instrumentType === 'convertible_note'
    ? parseIsoDate(spec.maturityDate || new Date(Date.now() + 730 * 24 * 3600 * 1000).toISOString()).toISOString()
    : null;

  const instrument = {
    id: spec.id || randomId('conv', 5),
    name: String(spec.name || `${instrumentType.toUpperCase()} — ${stakeholder.name}`).trim(),
    stakeholderId: stakeholder.id,
    instrumentType,
    principalCents,
    valuationCapCents,
    discountBps,
    interestRateBps,
    issueDate,
    maturityDate,
    mfn: Boolean(spec.mfn),
    proRataRights: Boolean(spec.proRataRights),
    boardConsentId: spec.boardConsentId || null,
    status: 'outstanding',
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
  };

  instrument.certificate = signCertificate(
    'CFGR1',
    {
      kind: 'CONVERTIBLE_INSTRUMENT',
      instrumentId: instrument.id,
      companyName: store.state.companyName,
      stakeholderId: stakeholder.id,
      stakeholderName: stakeholder.name,
      instrumentType: instrument.instrumentType,
      principalCents: instrument.principalCents,
      valuationCapCents: instrument.valuationCapCents,
      discountBps: instrument.discountBps,
      interestRateBps: instrument.interestRateBps,
      issueDate: instrument.issueDate,
      maturityDate: instrument.maturityDate,
    },
    store.state.signingKeys.active
  );

  store.state.convertibles.push(instrument);
  store.appendAudit({
    action: 'convertible.registered',
    actor,
    resourceType: 'convertible',
    resourceId: instrument.id,
    details: {
      instrumentType,
      stakeholderId: stakeholder.id,
      principalCents,
      valuationCapCents,
      discountBps,
    },
  });
  store.save();
  return instrument;
}

function computeAccruedAmountCents(instrument, asOfIso) {
  if (instrument.instrumentType !== 'convertible_note' || !instrument.interestRateBps) {
    return { principalCents: instrument.principalCents, accruedInterestCents: 0, totalBalanceCents: instrument.principalCents };
  }
  const start = parseIsoDate(instrument.issueDate).getTime();
  const end = parseIsoDate(asOfIso || new Date().toISOString()).getTime();
  const days = Math.max(0, Math.floor((end - start) / (24 * 3600 * 1000)));
  // Exact simple interest: floor(principal * rateBps * days / (10000 * 365))
  const accrued = Math.floor((instrument.principalCents * instrument.interestRateBps * days) / (10000 * 365));
  return {
    principalCents: instrument.principalCents,
    accruedInterestCents: accrued,
    totalBalanceCents: instrument.principalCents + accrued,
    daysAccrued: days,
  };
}

// --- Exact Priced Round Dilution Modeler (YC Post-Money SAFE + Pre-Money SAFE + Convertible Note + Pool Shuffle) ---
function modelPricedRound(store, spec, actor = 'system') {
  const lint = lintFinancingRound(spec);
  if (!lint.valid) {
    const err = new Error(`Invalid financing round parameters: ${lint.errors.join('; ')}`);
    err.statusCode = 400;
    err.code = 'INVALID_ROUND_SPEC';
    throw err;
  }

  const asOfDate = parseIsoDate(spec.asOfDate || new Date().toISOString()).toISOString();
  const preMoneyValuationCents = Number(spec.preMoneyValuationCents);
  const newMoneyCents = Number(spec.newMoneyCents);
  const postMoneyValuationCents = preMoneyValuationCents + newMoneyCents;
  const targetPostMoneyOptionPoolBps = Number(spec.targetPostMoneyOptionPoolBps ?? 1000);
  const leadInvestorName = String(spec.leadInvestorName || `${spec.roundName} Lead Investors`).trim();

  const capSummary = buildCapTableSummary(store, asOfDate);
  const existingIssuedAndGranted = capSummary.totalIssuedShares + capSummary.totalOptionsGrantedUnexercised;
  const existingUnallocatedPool = capSummary.totalOptionsAvailablePool;

  if (existingIssuedAndGranted <= 0) {
    const err = new Error('Cap table must have at least 1 issued share before modeling a priced round');
    err.statusCode = 400;
    err.code = 'EMPTY_CAP_TABLE';
    throw err;
  }

  const selectedIds = Array.isArray(spec.includeConvertibleIds) ? new Set(spec.includeConvertibleIds) : null;
  const convertibles = store.state.convertibles.filter(
    (c) => c.status === 'outstanding' && (!selectedIds || selectedIds.has(c.id))
  );

  // Separate YC Post-Money SAFEs vs Pre-Money SAFEs / Convertible Notes
  const postMoneySafes = convertibles.filter((c) => c.instrumentType === 'post_money_safe');
  const preMoneyConvertibles = convertibles.filter((c) => c.instrumentType !== 'post_money_safe');

  // Step 1: Compute YC Post-Money SAFE ownership fractions of Company Capitalization (pre-new-money)
  // Per YC Post-Money SAFE standard: SAFE owns principal / valuationCap of Company Capitalization (before new money)
  // If uncapped (discount only), resolves iteratively against round price.
  let postMoneySafeFractionSum = 0;
  for (const s of postMoneySafes) {
    if (s.valuationCapCents && s.valuationCapCents < preMoneyValuationCents) {
      postMoneySafeFractionSum += s.principalCents / s.valuationCapCents;
    } else if (s.discountBps > 0) {
      const effectiveVal = (preMoneyValuationCents * (10000 - s.discountBps)) / 10000;
      postMoneySafeFractionSum += s.principalCents / effectiveVal;
    } else {
      postMoneySafeFractionSum += s.principalCents / preMoneyValuationCents;
    }
  }

  if (postMoneySafeFractionSum >= 0.85) {
    const err = new Error('Post-money SAFE total dilution exceeds 85% ceiling — cap table insolvent under these terms');
    err.statusCode = 409;
    err.code = 'EXCESSIVE_SAFE_DILUTION';
    throw err;
  }

  // Iterative fixed-point solver (exact integer share counts, converges in <= 12 iterations)
  let poolTopUpShares = 0;
  let preMoneySafeShares = 0;
  let postMoneySafeShares = 0;
  let roundPricePerShareMicros = Math.max(1, Math.round((preMoneyValuationCents * 10000) / (existingIssuedAndGranted + existingUnallocatedPool)));
  let newInvestorShares = 0;

  let convertibleBreakdown = [];

  for (let iter = 0; iter < 25; iter += 1) {
    // Company Capitalization before new money (excluding post-money SAFEs, including pool top-up & pre-money convertibles)
    const preSafeCap = existingIssuedAndGranted + existingUnallocatedPool + poolTopUpShares + preMoneySafeShares;
    // YC Post-Money SAFE shares = preSafeCap * frac / (1 - frac)
    const totalPostMoneySafeSharesNext = postMoneySafeFractionSum > 0
      ? Math.round((preSafeCap * postMoneySafeFractionSum) / (1 - postMoneySafeFractionSum))
      : 0;

    const companyCapitalization = preSafeCap + totalPostMoneySafeSharesNext;
    // Exact price per share in micro-dollars (1 cent = 10,000 micro-cents? Better: 10000 sub-cents per cent => high precision)
    // Use micro-cents (1 cent = 10,000 units) to eliminate rounding drift while keeping integer arithmetic
    const nextPriceMicroCents = Math.max(1, Math.round((preMoneyValuationCents * 10000) / companyCapitalization));
    const nextNewInvestorShares = Math.round((newMoneyCents * 10000) / nextPriceMicroCents);

    // Compute individual convertible share conversions
    const nextBreakdown = [];
    let nextPreSafeTotal = 0;
    let nextPostSafeTotal = 0;

    for (const c of convertibles) {
      const bal = computeAccruedAmountCents(c, asOfDate);
      const balanceCents = bal.totalBalanceCents;
      const discountPriceMicroCents = c.discountBps > 0
        ? Math.max(1, Math.round((nextPriceMicroCents * (10000 - c.discountBps)) / 10000))
        : nextPriceMicroCents;

      let capPriceMicroCents = Infinity;
      if (c.valuationCapCents) {
        const denom = c.instrumentType === 'post_money_safe'
          ? companyCapitalization
          : (existingIssuedAndGranted + existingUnallocatedPool + poolTopUpShares);
        capPriceMicroCents = Math.max(1, Math.round((c.valuationCapCents * 10000) / Math.max(1, denom)));
      }

      const conversionPriceMicroCents = Math.min(nextPriceMicroCents, discountPriceMicroCents, capPriceMicroCents);
      const conversionMethod = conversionPriceMicroCents === capPriceMicroCents
        ? 'valuation_cap'
        : conversionPriceMicroCents === discountPriceMicroCents && c.discountBps > 0
          ? 'discount'
          : 'round_price';

      const sharesIssued = Math.round((balanceCents * 10000) / conversionPriceMicroCents);
      if (c.instrumentType === 'post_money_safe') {
        nextPostSafeTotal += sharesIssued;
      } else {
        nextPreSafeTotal += sharesIssued;
      }

      const sh = store.state.stakeholders.find((s) => s.id === c.stakeholderId);
      nextBreakdown.push({
        convertibleId: c.id,
        name: c.name,
        stakeholderId: c.stakeholderId,
        stakeholderName: sh ? sh.name : c.stakeholderId,
        instrumentType: c.instrumentType,
        principalCents: bal.principalCents,
        accruedInterestCents: bal.accruedInterestCents,
        totalBalanceCents: balanceCents,
        conversionMethod,
        conversionPriceCents: Number((conversionPriceMicroCents / 10000).toFixed(4)),
        sharesIssued,
      });
    }

    const totalPostSharesTentative = existingIssuedAndGranted + existingUnallocatedPool + poolTopUpShares + nextPreSafeTotal + nextPostSafeTotal + nextNewInvestorShares;
    const requiredUnallocatedPool = Math.ceil((totalPostSharesTentative * targetPostMoneyOptionPoolBps) / 10000);
    const nextPoolTopUp = Math.max(0, requiredUnallocatedPool - existingUnallocatedPool);

    const converged =
      nextPoolTopUp === poolTopUpShares &&
      nextPreSafeTotal === preMoneySafeShares &&
      nextPostSafeTotal === postMoneySafeShares &&
      nextNewInvestorShares === newInvestorShares;

    poolTopUpShares = nextPoolTopUp;
    preMoneySafeShares = nextPreSafeTotal;
    postMoneySafeShares = nextPostSafeTotal;
    roundPricePerShareMicros = nextPriceMicroCents;
    newInvestorShares = nextNewInvestorShares;
    convertibleBreakdown = nextBreakdown;

    if (converged) break;
  }

  const postMoneyTotalShares =
    existingIssuedAndGranted +
    existingUnallocatedPool +
    poolTopUpShares +
    preMoneySafeShares +
    postMoneySafeShares +
    newInvestorShares;

  const roundPricePerShareCents = Math.max(1, Math.round(roundPricePerShareMicros / 10000));
  const roundPriceExactCents = Number((roundPricePerShareMicros / 10000).toFixed(4));

  // Build Before vs. After ownership comparison table
  const postRowsRaw = [];
  for (const row of capSummary.stakeholderRows) {
    if (row.stakeholderId === '__UNALLOCATED_OPTION_POOL__') continue;
    const convertedShares = convertibleBreakdown
      .filter((cb) => cb.stakeholderId === row.stakeholderId)
      .reduce((acc, cb) => acc + cb.sharesIssued, 0);
    postRowsRaw.push({
      stakeholderId: row.stakeholderId,
      name: row.name,
      stakeholderType: row.stakeholderType,
      preShares: row.totalFullyDilutedShares,
      preOwnershipBps: row.ownershipBps,
      convertedShares,
      newRoundShares: 0,
      postShares: row.totalFullyDilutedShares + convertedShares,
    });
  }

  // Add SAFE/Note holders who did not previously hold stock
  const existingIds = new Set(postRowsRaw.map((r) => r.stakeholderId));
  for (const cb of convertibleBreakdown) {
    if (existingIds.has(cb.stakeholderId)) continue;
    const existingEntry = postRowsRaw.find((r) => r.stakeholderId === cb.stakeholderId);
    if (existingEntry) {
      existingEntry.convertedShares += cb.sharesIssued;
      existingEntry.postShares += cb.sharesIssued;
    } else {
      postRowsRaw.push({
        stakeholderId: cb.stakeholderId,
        name: cb.stakeholderName,
        stakeholderType: 'investor',
        preShares: 0,
        preOwnershipBps: 0,
        convertedShares: cb.sharesIssued,
        newRoundShares: 0,
        postShares: cb.sharesIssued,
      });
    }
  }

  // Add New Priced Round Investor
  postRowsRaw.push({
    stakeholderId: '__NEW_ROUND_INVESTORS__',
    name: `${leadInvestorName} (${spec.roundName})`,
    stakeholderType: 'new_investor',
    preShares: 0,
    preOwnershipBps: 0,
    convertedShares: 0,
    newRoundShares: newInvestorShares,
    postShares: newInvestorShares,
  });

  // Add Post-Money Unallocated Option Pool
  postRowsRaw.push({
    stakeholderId: '__UNALLOCATED_OPTION_POOL__',
    name: `${capSummary.optionPool.planName} (Unallocated Pool)`,
    stakeholderType: 'option_pool',
    preShares: existingUnallocatedPool,
    preOwnershipBps: (capSummary.stakeholderRows.find((r) => r.stakeholderId === '__UNALLOCATED_OPTION_POOL__') || {}).ownershipBps || 0,
    convertedShares: 0,
    newRoundShares: poolTopUpShares,
    postShares: existingUnallocatedPool + poolTopUpShares,
  });

  const postTable = allocateBpsExact(postRowsRaw, 'postShares').map((r) => ({
    ...r,
    postOwnershipBps: r.ownershipBps,
    dilutionDeltaBps: r.ownershipBps - r.preOwnershipBps,
  }));

  const modelResult = {
    id: randomId('dil', 5),
    modelType: 'PRICED_ROUND_DILUTION',
    roundName: String(spec.roundName).trim(),
    asOfDate,
    preMoneyValuationCents,
    newMoneyCents,
    postMoneyValuationCents,
    targetPostMoneyOptionPoolBps,
    existingFullyDilutedShares: capSummary.totalFullyDilutedShares,
    optionPoolTopUpShares: poolTopUpShares,
    convertibleSharesIssued: preMoneySafeShares + postMoneySafeShares,
    newInvestorShares,
    postMoneyTotalShares,
    roundPricePerShareCents,
    roundPriceExactCents,
    convertibleBreakdown,
    ownershipTable: postTable,
    warnings: lint.warnings,
    modeledAt: new Date().toISOString(),
    modeledBy: actorLabel(actor),
  };

  modelResult.certificate = signCertificate(
    'CFWR1',
    {
      modelType: modelResult.modelType,
      modelId: modelResult.id,
      companyName: store.state.companyName,
      roundName: modelResult.roundName,
      preMoneyValuationCents,
      newMoneyCents,
      postMoneyValuationCents,
      postMoneyTotalShares,
      roundPriceExactCents,
      optionPoolTopUpShares: poolTopUpShares,
      convertibleSharesIssued: preMoneySafeShares + postMoneySafeShares,
      newInvestorShares,
    },
    store.state.signingKeys.active
  );

  store.state.waterfallSnapshots.push(modelResult);
  if (store.state.waterfallSnapshots.length > 100) {
    store.state.waterfallSnapshots = store.state.waterfallSnapshots.slice(-100);
  }
  store.appendAudit({
    action: 'model.priced_round_simulated',
    actor,
    resourceType: 'dilution_model',
    resourceId: modelResult.id,
    details: {
      roundName: modelResult.roundName,
      preMoneyValuationCents,
      newMoneyCents,
      postMoneyTotalShares,
      roundPriceExactCents,
    },
  });
  store.save();
  return modelResult;
}

// --- Exact Penny-Reconciled Proportional Distribution ---
function distributeIntegerCents(totalCents, entries, weightField) {
  const totalWeight = entries.reduce((acc, e) => acc + (e[weightField] || 0), 0);
  if (totalCents <= 0 || totalWeight <= 0) {
    return entries.map(() => 0);
  }
  const withRaw = entries.map((e, idx) => {
    const exact = (totalCents * (e[weightField] || 0)) / totalWeight;
    const floored = Math.floor(exact);
    return { idx, floored, rem: exact - floored };
  });
  let remainder = totalCents - withRaw.reduce((a, b) => a + b.floored, 0);
  const sorted = [...withRaw].sort((a, b) => b.rem - a.rem || a.idx - b.idx);
  for (let i = 0; i < sorted.length && remainder > 0; i += 1) {
    sorted[i].floored += 1;
    remainder -= 1;
  }
  const out = new Array(entries.length);
  for (const row of withRaw) {
    out[row.idx] = row.floored;
  }
  return out;
}

// --- Exact Multi-Tier Exit Liquidation Waterfall Modeler ---
function modelWaterfall(store, spec, actor = 'system') {
  const exitProceedsCents = assertPositiveInt(spec.exitProceedsCents, 'exitProceedsCents');
  const carveOutCents = assertPositiveInt(spec.carveOutCents ?? 0, 'carveOutCents', true);
  if (carveOutCents > exitProceedsCents) {
    const err = new Error('carveOutCents cannot exceed exitProceedsCents');
    err.statusCode = 400;
    err.code = 'CARVEOUT_EXCEEDS_PROCEEDS';
    throw err;
  }
  const asOfDate = parseIsoDate(spec.asOfDate || new Date().toISOString()).toISOString();
  const accelerateAllOptions = Boolean(spec.accelerateAllOptions);

  const netDistributableCents = exitProceedsCents - carveOutCents;

  // Gather Preferred classes grouped by seniorityRank (descending)
  const classById = new Map(store.state.shareClasses.map((c) => [c.id, c]));
  const stakeholderById = new Map(store.state.stakeholders.map((s) => [s.id, s]));

  const preferredHoldingsByClass = new Map();
  const commonHoldings = [];
  for (const h of store.state.holdings) {
    if (h.status !== 'active') continue;
    const cls = classById.get(h.shareClassId);
    if (!cls) continue;
    if (cls.type === 'preferred') {
      if (!preferredHoldingsByClass.has(cls.id)) {
        preferredHoldingsByClass.set(cls.id, { shareClass: cls, holdings: [], totalShares: 0, totalPrefCents: 0 });
      }
      const bucket = preferredHoldingsByClass.get(cls.id);
      const liqPref = Math.round((h.shares * cls.originalIssuePriceCents * (cls.liquidationMultipleBps || 10000)) / 10000);
      bucket.holdings.push({ ...h, liqPrefCents: liqPref });
      bucket.totalShares += h.shares;
      bucket.totalPrefCents += liqPref;
    } else {
      commonHoldings.push(h);
    }
  }

  // Gather active options (vested, or all active if accelerateAllOptions=true)
  const activeOptionHolders = [];
  for (const g of store.state.optionGrants) {
    const vStatus = calculateVestingStatus(g, asOfDate);
    const eligible = accelerateAllOptions
      ? Math.max(0, g.totalShares - g.exercisedShares - g.cancelledShares)
      : vStatus.exercisableShares;
    if (eligible > 0) {
      activeOptionHolders.push({
        grantId: g.id,
        grantNumber: g.grantNumber,
        stakeholderId: g.stakeholderId,
        shares: eligible,
        strikePriceCents: g.strikePriceCents,
      });
    }
  }

  // Gather outstanding convertibles (1x liquidation preference vs common conversion if capped)
  const outstandingConvertibles = store.state.convertibles
    .filter((c) => c.status === 'outstanding')
    .map((c) => {
      const bal = computeAccruedAmountCents(c, asOfDate);
      return {
        ...c,
        liqPrefCents: bal.totalBalanceCents,
      };
    });

  // Sort preferred tiers by seniorityRank descending
  const prefClasses = Array.from(preferredHoldingsByClass.values()).sort(
    (a, b) => (b.shareClass.seniorityRank || 0) - (a.shareClass.seniorityRank || 0)
  );

  // Determine optimal conversion decision for Non-Participating Preferred classes and In-The-Money options
  const convertedClassIds = new Set();
  let inTheMoneyOptionIds = new Set();

  const totalCommonBaseShares = commonHoldings.reduce((acc, h) => acc + h.shares, 0);

  // Iterative optimal conversion & ITM option convergence
  for (let pass = 0; pass < 10; pass += 1) {
    let remaining = netDistributableCents;
    // Unconverted convertibles get paid after senior pref or pari passu at rank 1
    let prefPaidNonConverted = 0;
    for (const bucket of prefClasses) {
      if (convertedClassIds.has(bucket.shareClass.id)) continue;
      const take = Math.min(remaining, bucket.totalPrefCents);
      remaining -= take;
      prefPaidNonConverted += take;
    }
    const convPrefTotal = outstandingConvertibles.reduce((a, c) => a + c.liqPrefCents, 0);
    const convPaid = Math.min(remaining, convPrefTotal);
    remaining -= convPaid;

    // Participating preferred + converted preferred + common + ITM options share remaining residual
    const convertedPrefShares = prefClasses
      .filter((b) => convertedClassIds.has(b.shareClass.id))
      .reduce((acc, b) => acc + Math.floor((b.totalShares * (b.shareClass.conversionRatioBps || 10000)) / 10000), 0);
    const participatingPrefShares = prefClasses
      .filter((b) => !convertedClassIds.has(b.shareClass.id) && b.shareClass.participating)
      .reduce((acc, b) => acc + Math.floor((b.totalShares * (b.shareClass.conversionRatioBps || 10000)) / 10000), 0);

    const itmOptions = activeOptionHolders.filter((o) => inTheMoneyOptionIds.has(o.grantId));
    const itmOptionShares = itmOptions.reduce((a, o) => a + o.shares, 0);
    const itmStrikeProceeds = itmOptions.reduce((a, o) => a + o.shares * o.strikePriceCents, 0);

    const residualPoolWithStrikes = remaining + itmStrikeProceeds;
    const residualShares = totalCommonBaseShares + convertedPrefShares + participatingPrefShares + itmOptionShares;
    const impliedCommonPerShare = residualShares > 0 ? residualPoolWithStrikes / residualShares : 0;

    let changed = false;

    // Check which options are in-the-money
    const nextItm = new Set();
    for (const o of activeOptionHolders) {
      if (impliedCommonPerShare > o.strikePriceCents) {
        nextItm.add(o.grantId);
      }
    }
    if (nextItm.size !== inTheMoneyOptionIds.size || Array.from(nextItm).some((id) => !inTheMoneyOptionIds.has(id))) {
      inTheMoneyOptionIds = nextItm;
      changed = true;
    }

    // Check each non-participating preferred class: does converting yield strictly more than taking liquidation pref?
    for (const bucket of prefClasses) {
      if (bucket.shareClass.participating) continue;
      const asConvertedShares = Math.floor((bucket.totalShares * (bucket.shareClass.conversionRatioBps || 10000)) / 10000);
      const isCurrentlyConverted = convertedClassIds.has(bucket.shareClass.id);

      // Compute as-converted payout if this class converts
      const hypoResidual = isCurrentlyConverted
        ? residualPoolWithStrikes
        : (remaining + Math.min(netDistributableCents, bucket.totalPrefCents) + itmStrikeProceeds);
      const hypoShares = isCurrentlyConverted
        ? residualShares
        : (residualShares + asConvertedShares);
      const asConvertedPayout = hypoShares > 0 ? (hypoResidual * asConvertedShares) / hypoShares : 0;

      if (!isCurrentlyConverted && asConvertedPayout > bucket.totalPrefCents) {
        convertedClassIds.add(bucket.shareClass.id);
        changed = true;
      } else if (isCurrentlyConverted && asConvertedPayout < bucket.totalPrefCents) {
        convertedClassIds.delete(bucket.shareClass.id);
        changed = true;
      }
    }

    if (!changed) break;
  }

  // Final Exact Penny-Reconciled Payout Computation
  const payoutByStakeholder = new Map();
  function addPayout(stakeholderId, bucketName, cents) {
    if (cents <= 0) return;
    if (!payoutByStakeholder.has(stakeholderId)) {
      const sh = stakeholderById.get(stakeholderId);
      payoutByStakeholder.set(stakeholderId, {
        stakeholderId,
        name: sh ? sh.name : stakeholderId,
        stakeholderType: sh ? sh.stakeholderType : 'unknown',
        liquidationPreferenceCents: 0,
        commonAndConversionCents: 0,
        optionNetProceedsCents: 0,
        convertiblePayoutCents: 0,
        totalPayoutCents: 0,
      });
    }
    const row = payoutByStakeholder.get(stakeholderId);
    row[bucketName] += cents;
    row.totalPayoutCents += cents;
  }

  let remainingCents = netDistributableCents;
  const tierLog = [];

  // Tier 1+: Unconverted Preferred Liquidation Preferences by seniorityRank descending
  const rankGroups = new Map();
  for (const bucket of prefClasses) {
    if (convertedClassIds.has(bucket.shareClass.id)) continue;
    const rank = bucket.shareClass.seniorityRank || 1;
    if (!rankGroups.has(rank)) rankGroups.set(rank, []);
    rankGroups.get(rank).push(bucket);
  }

  const sortedRanks = Array.from(rankGroups.keys()).sort((a, b) => b - a);
  for (const rank of sortedRanks) {
    const groupBuckets = rankGroups.get(rank);
    const allHoldings = groupBuckets.flatMap((b) => b.holdings);
    const totalTierPref = allHoldings.reduce((a, h) => a + h.liqPrefCents, 0);
    const paidThisTier = Math.min(remainingCents, totalTierPref);
    const dist = distributeIntegerCents(paidThisTier, allHoldings, 'liqPrefCents');
    for (let i = 0; i < allHoldings.length; i += 1) {
      addPayout(allHoldings[i].stakeholderId, 'liquidationPreferenceCents', dist[i]);
    }
    remainingCents -= paidThisTier;
    tierLog.push({
      tier: `Preferred Seniority Rank ${rank} Liquidation Preference`,
      classes: groupBuckets.map((b) => b.shareClass.name),
      claimCents: totalTierPref,
      paidCents: paidThisTier,
    });
  }

  // Unconverted SAFEs / Convertible Notes (1x preference)
  if (outstandingConvertibles.length > 0 && remainingCents > 0) {
    const totalConvClaim = outstandingConvertibles.reduce((a, c) => a + c.liqPrefCents, 0);
    const paidConv = Math.min(remainingCents, totalConvClaim);
    const dist = distributeIntegerCents(paidConv, outstandingConvertibles, 'liqPrefCents');
    for (let i = 0; i < outstandingConvertibles.length; i += 1) {
      addPayout(outstandingConvertibles[i].stakeholderId, 'convertiblePayoutCents', dist[i]);
    }
    remainingCents -= paidConv;
    tierLog.push({
      tier: 'Outstanding Convertibles / SAFEs (1x Preference)',
      classes: outstandingConvertibles.map((c) => c.name),
      claimCents: totalConvClaim,
      paidCents: paidConv,
    });
  }

  // Residual Distribution: Common + Converted Preferred + Participating Preferred + ITM Options (net of strike)
  if (remainingCents > 0) {
    const residualEntries = [];
    for (const h of commonHoldings) {
      residualEntries.push({
        kind: 'common',
        stakeholderId: h.stakeholderId,
        weight: h.shares,
        strikeCostCents: 0,
      });
    }
    for (const bucket of prefClasses) {
      const isConv = convertedClassIds.has(bucket.shareClass.id);
      if (isConv || bucket.shareClass.participating) {
        const ratio = bucket.shareClass.conversionRatioBps || 10000;
        for (const h of bucket.holdings) {
          residualEntries.push({
            kind: isConv ? 'converted_preferred' : 'participating_preferred',
            stakeholderId: h.stakeholderId,
            weight: Math.floor((h.shares * ratio) / 10000),
            strikeCostCents: 0,
          });
        }
      }
    }
    for (const opt of activeOptionHolders) {
      if (inTheMoneyOptionIds.has(opt.grantId)) {
        residualEntries.push({
          kind: 'itm_option',
          stakeholderId: opt.stakeholderId,
          weight: opt.shares,
          strikeCostCents: opt.shares * opt.strikePriceCents,
        });
      }
    }

    const totalStrikeOffset = residualEntries.reduce((a, e) => a + e.strikeCostCents, 0);
    const grossPool = remainingCents + totalStrikeOffset;
    const grossDist = distributeIntegerCents(grossPool, residualEntries, 'weight');

    // Net out option strike costs so sum(netPayouts) === remainingCents exactly
    const netDist = grossDist.map((g, i) => Math.max(0, g - residualEntries[i].strikeCostCents));
    let netSum = netDist.reduce((a, b) => a + b, 0);
    let diff = remainingCents - netSum;
    // Reconcile any 1-cent rounding residual cleanly to the largest residual holder
    if (diff !== 0 && netDist.length > 0) {
      let maxIdx = 0;
      for (let i = 1; i < netDist.length; i += 1) {
        if (netDist[i] > netDist[maxIdx]) maxIdx = i;
      }
      netDist[maxIdx] += diff;
    }

    for (let i = 0; i < residualEntries.length; i += 1) {
      const e = residualEntries[i];
      const bucketField = e.kind === 'itm_option' ? 'optionNetProceedsCents' : 'commonAndConversionCents';
      addPayout(e.stakeholderId, bucketField, netDist[i]);
    }
    tierLog.push({
      tier: 'Residual Pro-Rata Pool (Common + Converted/Participating Preferred + ITM Options)',
      classes: [
        'Common',
        ...prefClasses.filter((b) => convertedClassIds.has(b.shareClass.id)).map((b) => `${b.shareClass.name} (Converted)`),
        ...prefClasses.filter((b) => !convertedClassIds.has(b.shareClass.id) && b.shareClass.participating).map((b) => `${b.shareClass.name} (Participating)`),
      ],
      claimCents: remainingCents,
      paidCents: remainingCents,
    });
    remainingCents = 0;
  }

  const payouts = Array.from(payoutByStakeholder.values()).sort((a, b) => b.totalPayoutCents - a.totalPayoutCents);
  const totalDistributedCents = payouts.reduce((a, p) => a + p.totalPayoutCents, 0);
  const reconciledExact = (totalDistributedCents + carveOutCents) === exitProceedsCents;

  const waterfall = {
    id: randomId('wfl', 5),
    modelType: 'EXIT_WATERFALL',
    asOfDate,
    exitProceedsCents,
    carveOutCents,
    netDistributableCents,
    totalDistributedCents,
    reconciledExact,
    accelerateAllOptions,
    convertedPreferredClassIds: Array.from(convertedClassIds),
    inTheMoneyOptionGrantIds: Array.from(inTheMoneyOptionIds),
    tierLog,
    payouts,
    modeledAt: new Date().toISOString(),
    modeledBy: actorLabel(actor),
  };

  waterfall.certificate = signCertificate(
    'CFWR1',
    {
      modelType: waterfall.modelType,
      modelId: waterfall.id,
      companyName: store.state.companyName,
      exitProceedsCents,
      carveOutCents,
      totalDistributedCents,
      reconciledExact,
      convertedPreferredClassIds: waterfall.convertedPreferredClassIds,
      stakeholderCount: payouts.length,
    },
    store.state.signingKeys.active
  );

  store.state.waterfallSnapshots.push(waterfall);
  if (store.state.waterfallSnapshots.length > 100) {
    store.state.waterfallSnapshots = store.state.waterfallSnapshots.slice(-100);
  }
  store.appendAudit({
    action: 'model.exit_waterfall_simulated',
    actor,
    resourceType: 'waterfall_model',
    resourceId: waterfall.id,
    details: {
      exitProceedsCents,
      carveOutCents,
      totalDistributedCents,
      reconciledExact,
      convertedCount: waterfall.convertedPreferredClassIds.length,
    },
  });
  store.save();
  return waterfall;
}

module.exports = {
  VALID_CONVERTIBLE_TYPES,
  lintFinancingRound,
  registerConvertible,
  computeAccruedAmountCents,
  modelPricedRound,
  modelWaterfall,
  distributeIntegerCents,
};
