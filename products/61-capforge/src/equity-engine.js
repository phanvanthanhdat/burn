'use strict';

const {
  randomId,
  signCertificate,
  actorLabel,
} = require('./security');

const VALID_CLASS_TYPES = new Set(['common', 'preferred']);
const VALID_ANTI_DILUTION = new Set(['none', 'broad_weighted_average', 'narrow_weighted_average', 'full_ratchet']);
const VALID_STAKEHOLDER_TYPES = new Set(['founder', 'employee', 'advisor', 'investor', 'entity']);
const VALID_GRANT_TYPES = new Set(['iso', 'nso', 'rsa', 'rsu']);
const VALID_VEST_FREQ = new Set(['monthly', 'quarterly', 'annual']);
const VALID_ACCELERATION = new Set(['none', 'single_trigger', 'double_trigger']);
const VALID_409A_METHODS = new Set(['opm_backsolve', 'pwerm', 'dcf', 'market_multiple']);

function assertPositiveInt(value, fieldName, allowZero = false) {
  const n = Number(value);
  if (!Number.isInteger(n) || (allowZero ? n < 0 : n <= 0)) {
    const err = new Error(`${fieldName} must be an integer ${allowZero ? '>= 0' : '> 0'}`);
    err.statusCode = 400;
    err.code = 'INVALID_INTEGER';
    throw err;
  }
  return n;
}

function parseIsoDate(dateStr, fallbackIso = null) {
  const raw = dateStr || fallbackIso || new Date().toISOString();
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) {
    const err = new Error(`Invalid ISO date: ${dateStr}`);
    err.statusCode = 400;
    err.code = 'INVALID_DATE';
    throw err;
  }
  return d;
}

function fullMonthsBetween(startIso, asOfIso) {
  const start = parseIsoDate(startIso);
  const asOf = parseIsoDate(asOfIso);
  if (asOf.getTime() < start.getTime()) return 0;
  let months = (asOf.getUTCFullYear() - start.getUTCFullYear()) * 12 + (asOf.getUTCMonth() - start.getUTCMonth());
  if (asOf.getUTCDate() < start.getUTCDate()) {
    months -= 1;
  }
  return Math.max(0, months);
}

function addDaysIso(baseIso, days) {
  const d = parseIsoDate(baseIso);
  d.setUTCDate(d.getUTCDate() + Number(days));
  return d.toISOString();
}

function addMonthsIso(baseIso, months) {
  const d = parseIsoDate(baseIso);
  const day = d.getUTCDate();
  d.setUTCMonth(d.getUTCMonth() + Number(months));
  if (d.getUTCDate() < day) {
    d.setUTCDate(0);
  }
  return d.toISOString();
}

function checkNotFrozen(store, shareClassId = null) {
  if (store.state.workspaceFreeze && store.state.workspaceFreeze.frozen) {
    const err = new Error(`Workspace is frozen: ${store.state.workspaceFreeze.reason || 'Compliance freeze active'}`);
    err.statusCode = 423;
    err.code = 'WORKSPACE_FROZEN';
    throw err;
  }
  if (shareClassId && store.state.classFreezes && store.state.classFreezes[shareClassId] && store.state.classFreezes[shareClassId].frozen) {
    const err = new Error(`Share class ${shareClassId} is frozen: ${store.state.classFreezes[shareClassId].reason || 'Class freeze active'}`);
    err.statusCode = 423;
    err.code = 'SHARE_CLASS_FROZEN';
    throw err;
  }
}

// --- Share Class Management ---
function createShareClass(store, spec, actor = 'system') {
  checkNotFrozen(store);
  const name = String(spec.name || '').trim();
  if (name.length < 2) {
    const err = new Error('Share class name is required');
    err.statusCode = 400;
    err.code = 'INVALID_SHARE_CLASS';
    throw err;
  }
  const type = String(spec.type || 'common').toLowerCase();
  if (!VALID_CLASS_TYPES.has(type)) {
    const err = new Error(`Invalid share class type: ${type}`);
    err.statusCode = 400;
    err.code = 'INVALID_SHARE_CLASS_TYPE';
    throw err;
  }
  const authorizedShares = assertPositiveInt(spec.authorizedShares, 'authorizedShares');
  const parValueMicros = assertPositiveInt(spec.parValueMicros ?? 100, 'parValueMicros', true);
  const originalIssuePriceCents = assertPositiveInt(spec.originalIssuePriceCents ?? 0, 'originalIssuePriceCents', true);
  const liquidationMultipleBps = type === 'preferred'
    ? assertPositiveInt(spec.liquidationMultipleBps ?? 10000, 'liquidationMultipleBps')
    : 0;
  const seniorityRank = type === 'preferred'
    ? assertPositiveInt(spec.seniorityRank ?? 1, 'seniorityRank')
    : 0;
  const conversionRatioBps = assertPositiveInt(spec.conversionRatioBps ?? 10000, 'conversionRatioBps');
  const votingMultiplierBps = assertPositiveInt(spec.votingMultiplierBps ?? 10000, 'votingMultiplierBps', true);
  const participating = type === 'preferred' ? Boolean(spec.participating) : false;
  const participationCapMultipleBps = participating && spec.participationCapMultipleBps
    ? assertPositiveInt(spec.participationCapMultipleBps, 'participationCapMultipleBps')
    : null;
  const antiDilution = VALID_ANTI_DILUTION.has(String(spec.antiDilution || 'none'))
    ? String(spec.antiDilution || 'none')
    : 'none';

  const shareClass = {
    id: spec.id || randomId('cls', 5),
    name,
    symbol: String(spec.symbol || (type === 'common' ? 'COM' : 'PREF')).toUpperCase().slice(0, 12),
    type,
    authorizedShares,
    parValueMicros,
    originalIssuePriceCents,
    liquidationMultipleBps,
    participating,
    participationCapMultipleBps,
    seniorityRank,
    conversionRatioBps,
    votingMultiplierBps,
    antiDilution,
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
  };

  store.state.shareClasses.push(shareClass);
  store.appendAudit({
    action: 'share_class.created',
    actor,
    resourceType: 'share_class',
    resourceId: shareClass.id,
    details: { name: shareClass.name, type, authorizedShares },
  });
  store.save();
  return shareClass;
}

function configureOptionPool(store, { planName, shareClassId, authorizedPoolShares }, actor = 'system') {
  checkNotFrozen(store, shareClassId);
  const cls = store.state.shareClasses.find((c) => c.id === shareClassId && c.type === 'common');
  if (!cls) {
    const err = new Error('Option pool must reference an existing common share class');
    err.statusCode = 404;
    err.code = 'COMMON_CLASS_NOT_FOUND';
    throw err;
  }
  const poolShares = assertPositiveInt(authorizedPoolShares, 'authorizedPoolShares', true);
  const issuedCommon = store.state.holdings
    .filter((h) => h.shareClassId === cls.id && h.status === 'active')
    .reduce((acc, h) => acc + h.shares, 0);
  if (issuedCommon + poolShares > cls.authorizedShares) {
    const err = new Error(`Option pool (${poolShares}) + issued common (${issuedCommon}) exceeds authorized common shares (${cls.authorizedShares})`);
    err.statusCode = 409;
    err.code = 'AUTHORIZED_SHARES_EXCEEDED';
    throw err;
  }

  store.state.optionPool = {
    planName: String(planName || store.state.optionPool.planName || 'Equity Incentive Plan').trim(),
    shareClassId: cls.id,
    authorizedPoolShares: poolShares,
    updatedAt: new Date().toISOString(),
    updatedBy: actorLabel(actor),
  };
  store.appendAudit({
    action: 'option_pool.configured',
    actor,
    resourceType: 'option_pool',
    resourceId: cls.id,
    details: { planName: store.state.optionPool.planName, authorizedPoolShares: poolShares },
  });
  store.save();
  return getOptionPoolSummary(store);
}

function getOptionPoolSummary(store) {
  const pool = store.state.optionPool || { planName: 'Equity Incentive Plan', shareClassId: null, authorizedPoolShares: 0 };
  let grantedActive = 0;
  let exercisedTotal = 0;
  let cancelledTotal = 0;
  for (const g of store.state.optionGrants) {
    const remainingActive = Math.max(0, g.totalShares - g.exercisedShares - g.cancelledShares);
    grantedActive += remainingActive;
    exercisedTotal += g.exercisedShares;
    cancelledTotal += g.cancelledShares;
  }
  // Pool usage counts active unexercised grants + exercised grants (since exercised options came out of pool reserve)
  const consumedShares = grantedActive + exercisedTotal;
  const availableShares = Math.max(0, pool.authorizedPoolShares - consumedShares);
  const utilizationBps = pool.authorizedPoolShares > 0
    ? Math.round((consumedShares * 10000) / pool.authorizedPoolShares)
    : 0;
  return {
    planName: pool.planName,
    shareClassId: pool.shareClassId,
    authorizedPoolShares: pool.authorizedPoolShares,
    grantedUnexercisedShares: grantedActive,
    exercisedShares: exercisedTotal,
    cancelledReturnedShares: cancelledTotal,
    consumedShares,
    availableShares,
    utilizationBps,
  };
}

// --- Stakeholder Management ---
function createStakeholder(store, spec, actor = 'system') {
  const name = String(spec.name || '').trim();
  const email = String(spec.email || '').trim().toLowerCase();
  if (name.length < 2 || !email.includes('@')) {
    const err = new Error('Stakeholder name and valid email are required');
    err.statusCode = 400;
    err.code = 'INVALID_STAKEHOLDER';
    throw err;
  }
  const stakeholderType = String(spec.stakeholderType || 'employee').toLowerCase();
  if (!VALID_STAKEHOLDER_TYPES.has(stakeholderType)) {
    const err = new Error(`Invalid stakeholderType: ${stakeholderType}`);
    err.statusCode = 400;
    err.code = 'INVALID_STAKEHOLDER_TYPE';
    throw err;
  }
  const stakeholder = {
    id: spec.id || randomId('sh', 5),
    name,
    email,
    stakeholderType,
    title: String(spec.title || '').trim(),
    taxJurisdiction: String(spec.taxJurisdiction || 'US').toUpperCase().slice(0, 8),
    accreditedInvestor: Boolean(spec.accreditedInvestor),
    legalHold: Boolean(spec.legalHold),
    legalHoldReason: spec.legalHold ? String(spec.legalHoldReason || 'Litigation / dispute hold') : '',
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
  };
  store.state.stakeholders.push(stakeholder);
  store.appendAudit({
    action: 'stakeholder.created',
    actor,
    resourceType: 'stakeholder',
    resourceId: stakeholder.id,
    details: { name: stakeholder.name, stakeholderType },
  });
  store.save();
  return stakeholder;
}

function setStakeholderLegalHold(store, stakeholderId, legalHold, reason = '', actor = 'system') {
  const sh = store.state.stakeholders.find((s) => s.id === stakeholderId);
  if (!sh) {
    const err = new Error('Stakeholder not found');
    err.statusCode = 404;
    err.code = 'STAKEHOLDER_NOT_FOUND';
    throw err;
  }
  sh.legalHold = Boolean(legalHold);
  sh.legalHoldReason = sh.legalHold ? String(reason || 'Legal hold enforced').trim() : '';
  store.appendAudit({
    action: sh.legalHold ? 'stakeholder.legal_hold_enabled' : 'stakeholder.legal_hold_released',
    actor,
    resourceType: 'stakeholder',
    resourceId: sh.id,
    details: { legalHold: sh.legalHold, reason: sh.legalHoldReason },
  });
  store.save();
  return sh;
}

// --- 409A Valuations ---
function record409aValuation(store, spec, actor = 'system') {
  checkNotFrozen(store);
  const fmvPerShareCents = assertPositiveInt(spec.fmvPerShareCents, 'fmvPerShareCents');
  const enterpriseValueCents = assertPositiveInt(spec.enterpriseValueCents ?? 0, 'enterpriseValueCents', true);
  const valuationDate = parseIsoDate(spec.valuationDate || new Date().toISOString()).toISOString();
  const effectiveDate = parseIsoDate(spec.effectiveDate || valuationDate).toISOString();
  const expiresAt = spec.expiresAt
    ? parseIsoDate(spec.expiresAt).toISOString()
    : addMonthsIso(valuationDate, 12);
  const methodology = VALID_409A_METHODS.has(String(spec.methodology || 'opm_backsolve'))
    ? String(spec.methodology || 'opm_backsolve')
    : 'opm_backsolve';

  for (const prev of store.state.valuations409a) {
    if (prev.status === 'active') {
      prev.status = 'superseded';
    }
  }

  const val = {
    id: spec.id || randomId('v409a', 5),
    provider: String(spec.provider || 'Independent Valuation Advisory LLC').trim(),
    valuationDate,
    effectiveDate,
    expiresAt,
    fmvPerShareCents,
    enterpriseValueCents,
    methodology,
    materialEventInvalidated: false,
    invalidationReason: '',
    status: 'active',
    boardConsentId: spec.boardConsentId || null,
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
  };

  store.state.valuations409a.push(val);
  store.appendAudit({
    action: 'valuation_409a.recorded',
    actor,
    resourceType: 'valuation_409a',
    resourceId: val.id,
    details: { fmvPerShareCents, valuationDate, expiresAt, provider: val.provider },
  });
  store.save();
  return val;
}

function getActive409a(store, asOfIso = null) {
  const now = parseIsoDate(asOfIso || new Date().toISOString());
  const active = store.state.valuations409a.find((v) => v.status === 'active');
  if (!active) {
    return { valuation: null, valid: false, reason: 'NO_ACTIVE_409A' };
  }
  if (active.materialEventInvalidated) {
    return { valuation: active, valid: false, reason: 'MATERIAL_EVENT_INVALIDATED' };
  }
  const exp = parseIsoDate(active.expiresAt);
  if (now.getTime() > exp.getTime()) {
    return { valuation: active, valid: false, reason: 'EXPIRED_409A' };
  }
  const daysRemaining = Math.floor((exp.getTime() - now.getTime()) / (24 * 3600 * 1000));
  return { valuation: active, valid: true, daysRemaining };
}

function invalidate409a(store, valuationId, reason, actor = 'system') {
  const val = store.state.valuations409a.find((v) => v.id === valuationId);
  if (!val) {
    const err = new Error('409A valuation not found');
    err.statusCode = 404;
    err.code = 'VALUATION_409A_NOT_FOUND';
    throw err;
  }
  val.materialEventInvalidated = true;
  val.invalidationReason = String(reason || 'Material financing event').trim();
  val.status = 'invalidated';
  store.appendAudit({
    action: 'valuation_409a.invalidated',
    actor,
    resourceType: 'valuation_409a',
    resourceId: val.id,
    details: { reason: val.invalidationReason },
  });
  store.save();
  return val;
}

// --- Stock Certificate Issuance ---
function getClassIssuedShares(store, shareClassId) {
  return store.state.holdings
    .filter((h) => h.shareClassId === shareClassId && h.status === 'active')
    .reduce((acc, h) => acc + h.shares, 0);
}

function issueStock(store, spec, actor = 'system') {
  const shareClass = store.state.shareClasses.find((c) => c.id === spec.shareClassId);
  if (!shareClass) {
    const err = new Error('Share class not found');
    err.statusCode = 404;
    err.code = 'SHARE_CLASS_NOT_FOUND';
    throw err;
  }
  checkNotFrozen(store, shareClass.id);
  const stakeholder = store.state.stakeholders.find((s) => s.id === spec.stakeholderId);
  if (!stakeholder) {
    const err = new Error('Stakeholder not found');
    err.statusCode = 404;
    err.code = 'STAKEHOLDER_NOT_FOUND';
    throw err;
  }

  const shares = assertPositiveInt(spec.shares, 'shares');
  const pricePerShareCents = assertPositiveInt(spec.pricePerShareCents ?? shareClass.originalIssuePriceCents ?? 0, 'pricePerShareCents', true);
  const currentIssued = getClassIssuedShares(store, shareClass.id);
  const poolReserve = (store.state.optionPool && store.state.optionPool.shareClassId === shareClass.id && !spec.fromOptionExercise)
    ? Math.max(0, store.state.optionPool.authorizedPoolShares - getOptionPoolSummary(store).exercisedShares)
    : 0;

  if (currentIssued + shares + poolReserve > shareClass.authorizedShares) {
    const err = new Error(`Issuance of ${shares} shares exceeds authorized limit (${shareClass.authorizedShares}) for ${shareClass.name}`);
    err.statusCode = 409;
    err.code = 'AUTHORIZED_SHARES_EXCEEDED';
    throw err;
  }

  const issueDate = parseIsoDate(spec.issueDate || new Date().toISOString()).toISOString();
  const restrictedVesting = Boolean(spec.restrictedVesting);
  const section83bRequired = restrictedVesting || Boolean(spec.section83bRequired);
  const section83bFiled = Boolean(spec.section83bFiled);
  const section83bDeadline = section83bRequired ? addDaysIso(issueDate, 30) : null;

  const certNum = store.nextCertificateNumber(shareClass.type === 'preferred' ? 'PS' : 'CS');
  const holding = {
    id: spec.id || randomId('hld', 5),
    certificateNumber: certNum,
    stakeholderId: stakeholder.id,
    shareClassId: shareClass.id,
    shares,
    pricePerShareCents,
    costBasisCents: shares * pricePerShareCents,
    issueDate,
    restrictedVesting,
    section83bRequired,
    section83bFiled,
    section83bFiledAt: section83bFiled ? (spec.section83bFiledAt || issueDate) : null,
    section83bDeadline,
    boardConsentId: spec.boardConsentId || null,
    fromOptionGrantId: spec.fromOptionGrantId || null,
    legend: String(spec.legend || 'RULE_144_RESTRICTED'),
    status: 'active',
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
  };

  const cert = signCertificate(
    'CFGR1',
    {
      kind: 'STOCK_CERTIFICATE',
      certificateNumber: holding.certificateNumber,
      holdingId: holding.id,
      companyName: store.state.companyName,
      stakeholderId: stakeholder.id,
      stakeholderName: stakeholder.name,
      shareClassId: shareClass.id,
      shareClassName: shareClass.name,
      shares: holding.shares,
      pricePerShareCents: holding.pricePerShareCents,
      costBasisCents: holding.costBasisCents,
      issueDate: holding.issueDate,
      boardConsentId: holding.boardConsentId,
    },
    store.state.signingKeys.active
  );
  holding.certificate = cert;

  store.state.holdings.push(holding);
  store.appendAudit({
    action: 'stock.issued',
    actor,
    resourceType: 'holding',
    resourceId: holding.id,
    details: {
      certificateNumber: holding.certificateNumber,
      stakeholderId: stakeholder.id,
      shareClassId: shareClass.id,
      shares,
      pricePerShareCents,
    },
  });
  store.save();
  return holding;
}

// --- Deterministic Cliff & Periodic Vesting Engine ---
function calculateVestingStatus(grant, asOfIso = null) {
  const effectiveAsOf = grant.terminatedAt && (!asOfIso || parseIsoDate(asOfIso).getTime() > parseIsoDate(grant.terminatedAt).getTime())
    ? grant.terminatedAt
    : (asOfIso || new Date().toISOString());

  const total = grant.totalShares;
  const totalMonths = grant.totalMonths;
  const cliffMonths = grant.cliffMonths;
  const elapsedMonths = fullMonthsBetween(grant.vestingStartDate, effectiveAsOf);

  let vestedShares = 0;
  if (totalMonths === 0) {
    vestedShares = total;
  } else if (elapsedMonths >= totalMonths) {
    vestedShares = total;
  } else if (elapsedMonths < cliffMonths) {
    vestedShares = 0;
  } else {
    const step = grant.vestingFrequency === 'annual' ? 12 : grant.vestingFrequency === 'quarterly' ? 3 : 1;
    // Cliff vests all months up to cliffMonths, then steps in whole periods after cliff
    const postCliffMonths = elapsedMonths - cliffMonths;
    const completedPostCliffSteps = Math.floor(postCliffMonths / step) * step;
    const effectiveMonths = Math.min(totalMonths, cliffMonths + completedPostCliffSteps);
    vestedShares = Math.floor((total * effectiveMonths) / totalMonths);
  }

  // Never drop below already exercised shares (e.g. early exercise with 83b)
  const effectiveVested = Math.min(total - grant.cancelledShares, Math.max(vestedShares, 0));
  const exercisableRaw = grant.earlyExerciseAllowed && !grant.terminatedAt
    ? Math.max(0, total - grant.exercisedShares - grant.cancelledShares)
    : Math.max(0, effectiveVested - grant.exercisedShares);

  const ptepExpired = Boolean(
    grant.terminatedAt &&
    grant.ptepExpiresAt &&
    parseIsoDate(asOfIso || new Date().toISOString()).getTime() > parseIsoDate(grant.ptepExpiresAt).getTime()
  );

  const exercisableShares = ptepExpired ? 0 : exercisableRaw;
  const unvestedShares = Math.max(0, total - effectiveVested - grant.cancelledShares);

  return {
    asOfDate: parseIsoDate(asOfIso || new Date().toISOString()).toISOString(),
    effectiveVestingCutoff: parseIsoDate(effectiveAsOf).toISOString(),
    elapsedMonths,
    totalShares: total,
    vestedShares: effectiveVested,
    unvestedShares,
    exercisedShares: grant.exercisedShares,
    cancelledShares: grant.cancelledShares,
    exercisableShares,
    ptepExpired,
    vestedBps: total > 0 ? Math.round((effectiveVested * 10000) / total) : 0,
  };
}

function buildVestingSchedule(grant) {
  const total = grant.totalShares;
  const totalMonths = grant.totalMonths;
  const cliffMonths = grant.cliffMonths;
  if (totalMonths === 0) {
    return [{
      tranche: 1,
      vestDate: grant.vestingStartDate,
      monthsElapsed: 0,
      sharesVesting: total,
      cumulativeVested: total,
    }];
  }
  const step = grant.vestingFrequency === 'annual' ? 12 : grant.vestingFrequency === 'quarterly' ? 3 : 1;
  const schedule = [];
  let prevCum = 0;

  if (cliffMonths > 0 && cliffMonths <= totalMonths) {
    const cum = cliffMonths === totalMonths ? total : Math.floor((total * cliffMonths) / totalMonths);
    schedule.push({
      tranche: schedule.length + 1,
      vestDate: addMonthsIso(grant.vestingStartDate, cliffMonths),
      monthsElapsed: cliffMonths,
      sharesVesting: cum - prevCum,
      cumulativeVested: cum,
      isCliff: true,
    });
    prevCum = cum;
  }

  for (let m = cliffMonths + step; m <= totalMonths; m += step) {
    const isFinal = m >= totalMonths || m + step > totalMonths;
    const effectiveM = isFinal ? totalMonths : m;
    const cum = effectiveM === totalMonths ? total : Math.floor((total * effectiveM) / totalMonths);
    if (cum > prevCum) {
      schedule.push({
        tranche: schedule.length + 1,
        vestDate: addMonthsIso(grant.vestingStartDate, effectiveM),
        monthsElapsed: effectiveM,
        sharesVesting: cum - prevCum,
        cumulativeVested: cum,
        isCliff: false,
      });
      prevCum = cum;
    }
    if (effectiveM === totalMonths) break;
  }

  // Exact remainder safety check
  if (prevCum < total && schedule.length > 0) {
    const diff = total - prevCum;
    schedule[schedule.length - 1].sharesVesting += diff;
    schedule[schedule.length - 1].cumulativeVested = total;
  }

  return schedule;
}

// --- Option Grant Issuance with 409A Guard ---
function grantOptions(store, spec, actor = 'system') {
  const pool = store.state.optionPool;
  if (!pool || !pool.shareClassId) {
    const err = new Error('Option pool is not configured');
    err.statusCode = 400;
    err.code = 'OPTION_POOL_NOT_CONFIGURED';
    throw err;
  }
  checkNotFrozen(store, pool.shareClassId);

  const stakeholder = store.state.stakeholders.find((s) => s.id === spec.stakeholderId);
  if (!stakeholder) {
    const err = new Error('Stakeholder not found');
    err.statusCode = 404;
    err.code = 'STAKEHOLDER_NOT_FOUND';
    throw err;
  }

  const grantType = String(spec.grantType || 'iso').toLowerCase();
  if (!VALID_GRANT_TYPES.has(grantType)) {
    const err = new Error(`Invalid grantType: ${grantType}`);
    err.statusCode = 400;
    err.code = 'INVALID_GRANT_TYPE';
    throw err;
  }

  const totalShares = assertPositiveInt(spec.totalShares, 'totalShares');
  const strikePriceCents = assertPositiveInt(spec.strikePriceCents, 'strikePriceCents', grantType === 'rsu');
  const totalMonths = assertPositiveInt(spec.totalMonths ?? 48, 'totalMonths', true);
  const cliffMonths = assertPositiveInt(spec.cliffMonths ?? 12, 'cliffMonths', true);
  if (cliffMonths > totalMonths) {
    const err = new Error('cliffMonths cannot exceed totalMonths');
    err.statusCode = 400;
    err.code = 'INVALID_VESTING_TERMS';
    throw err;
  }

  const poolSummary = getOptionPoolSummary(store);
  if (totalShares > poolSummary.availableShares) {
    const err = new Error(`Requested ${totalShares} options exceeds available pool (${poolSummary.availableShares})`);
    err.statusCode = 409;
    err.code = 'OPTION_POOL_EXHAUSTED';
    throw err;
  }

  const grantDate = parseIsoDate(spec.grantDate || new Date().toISOString()).toISOString();
  const vestingStartDate = parseIsoDate(spec.vestingStartDate || grantDate).toISOString();
  const vestingFrequency = VALID_VEST_FREQ.has(String(spec.vestingFrequency || 'monthly'))
    ? String(spec.vestingFrequency || 'monthly')
    : 'monthly';
  const acceleration = VALID_ACCELERATION.has(String(spec.acceleration || 'double_trigger'))
    ? String(spec.acceleration || 'double_trigger')
    : 'double_trigger';
  const postTerminationExerciseDays = assertPositiveInt(spec.postTerminationExerciseDays ?? 90, 'postTerminationExerciseDays');

  // Strict IRC §409A Strike-Price Compliance Check for ISO/NSO
  let valuation409aId = null;
  if (grantType === 'iso' || grantType === 'nso') {
    const v409 = getActive409a(store, grantDate);
    if (!v409.valid) {
      const err = new Error(`Cannot grant ${grantType.toUpperCase()} options without a valid non-expired 409A valuation (${v409.reason})`);
      err.statusCode = 409;
      err.code = `VALUATION_${v409.reason}`;
      throw err;
    }
    if (strikePriceCents < v409.valuation.fmvPerShareCents) {
      const err = new Error(
        `Strike price (${strikePriceCents}c) is below active 409A FMV (${v409.valuation.fmvPerShareCents}c) — IRC §409A violation`
      );
      err.statusCode = 409;
      err.code = 'BELOW_409A_FMV';
      throw err;
    }
    valuation409aId = v409.valuation.id;
  }

  const grantNumber = store.nextGrantNumber();
  const grant = {
    id: spec.id || randomId('opt', 5),
    grantNumber,
    stakeholderId: stakeholder.id,
    shareClassId: pool.shareClassId,
    grantType,
    totalShares,
    strikePriceCents,
    grantDate,
    vestingStartDate,
    cliffMonths,
    totalMonths,
    vestingFrequency,
    acceleration,
    earlyExerciseAllowed: Boolean(spec.earlyExerciseAllowed),
    postTerminationExerciseDays,
    exercisedShares: 0,
    cancelledShares: 0,
    terminatedAt: null,
    ptepExpiresAt: null,
    valuation409aId,
    boardConsentId: spec.boardConsentId || null,
    status: 'active',
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
  };

  grant.certificate = signCertificate(
    'CFGR1',
    {
      kind: 'OPTION_GRANT',
      grantNumber: grant.grantNumber,
      grantId: grant.id,
      companyName: store.state.companyName,
      stakeholderId: stakeholder.id,
      stakeholderName: stakeholder.name,
      grantType: grant.grantType,
      totalShares: grant.totalShares,
      strikePriceCents: grant.strikePriceCents,
      grantDate: grant.grantDate,
      vestingStartDate: grant.vestingStartDate,
      cliffMonths: grant.cliffMonths,
      totalMonths: grant.totalMonths,
      valuation409aId: grant.valuation409aId,
      boardConsentId: grant.boardConsentId,
    },
    store.state.signingKeys.active
  );

  store.state.optionGrants.push(grant);
  store.appendAudit({
    action: 'option.granted',
    actor,
    resourceType: 'option_grant',
    resourceId: grant.id,
    details: {
      grantNumber,
      stakeholderId: stakeholder.id,
      grantType,
      totalShares,
      strikePriceCents,
      valuation409aId,
    },
  });
  store.save();
  return grant;
}

function exerciseOptions(store, grantId, { shares, exerciseDate = null, section83bFiled = false }, actor = 'system') {
  const grant = store.state.optionGrants.find((g) => g.id === grantId);
  if (!grant) {
    const err = new Error('Option grant not found');
    err.statusCode = 404;
    err.code = 'OPTION_GRANT_NOT_FOUND';
    throw err;
  }
  checkNotFrozen(store, grant.shareClassId);
  const qty = assertPositiveInt(shares, 'shares');
  const exDate = parseIsoDate(exerciseDate || new Date().toISOString()).toISOString();
  const status = calculateVestingStatus(grant, exDate);

  if (status.ptepExpired) {
    const err = new Error('Post-termination exercise period (PTEP) has expired');
    err.statusCode = 409;
    err.code = 'PTEP_EXPIRED';
    throw err;
  }
  if (qty > status.exercisableShares) {
    const err = new Error(`Requested exercise (${qty}) exceeds exercisable shares (${status.exercisableShares})`);
    err.statusCode = 409;
    err.code = 'INSUFFICIENT_EXERCISABLE_SHARES';
    throw err;
  }

  grant.exercisedShares += qty;
  if (grant.exercisedShares + grant.cancelledShares >= grant.totalShares) {
    grant.status = 'fully_exercised';
  }

  const isEarly = qty > Math.max(0, status.vestedShares - (grant.exercisedShares - qty));
  const holding = issueStock(
    store,
    {
      stakeholderId: grant.stakeholderId,
      shareClassId: grant.shareClassId,
      shares: qty,
      pricePerShareCents: grant.strikePriceCents,
      issueDate: exDate,
      restrictedVesting: isEarly,
      section83bRequired: isEarly,
      section83bFiled: Boolean(section83bFiled),
      fromOptionExercise: true,
      fromOptionGrantId: grant.id,
      boardConsentId: grant.boardConsentId,
    },
    actor
  );

  store.appendAudit({
    action: 'option.exercised',
    actor,
    resourceType: 'option_grant',
    resourceId: grant.id,
    details: {
      grantNumber: grant.grantNumber,
      sharesExercised: qty,
      exerciseCostCents: qty * grant.strikePriceCents,
      resultingHoldingId: holding.id,
      certificateNumber: holding.certificateNumber,
    },
  });
  store.save();

  return {
    grant,
    holding,
    exerciseCostCents: qty * grant.strikePriceCents,
    vestingStatus: calculateVestingStatus(grant, exDate),
  };
}

function terminateOptionGrant(store, grantId, { terminationDate = null, reason = 'Departure' }, actor = 'system') {
  const grant = store.state.optionGrants.find((g) => g.id === grantId);
  if (!grant) {
    const err = new Error('Option grant not found');
    err.statusCode = 404;
    err.code = 'OPTION_GRANT_NOT_FOUND';
    throw err;
  }
  checkNotFrozen(store, grant.shareClassId);
  if (grant.terminatedAt) {
    const err = new Error('Option grant is already terminated');
    err.statusCode = 409;
    err.code = 'GRANT_ALREADY_TERMINATED';
    throw err;
  }

  const termIso = parseIsoDate(terminationDate || new Date().toISOString()).toISOString();
  const statusAtTerm = calculateVestingStatus(grant, termIso);
  const unvestedToCancel = Math.max(0, grant.totalShares - Math.max(statusAtTerm.vestedShares, grant.exercisedShares) - grant.cancelledShares);

  grant.terminatedAt = termIso;
  grant.ptepExpiresAt = addDaysIso(termIso, grant.postTerminationExerciseDays);
  grant.cancelledShares += unvestedToCancel;
  grant.terminationReason = String(reason || 'Departure').trim();
  grant.status = grant.exercisedShares >= statusAtTerm.vestedShares ? 'terminated_closed' : 'terminated_ptep';

  store.appendAudit({
    action: 'option.terminated',
    actor,
    resourceType: 'option_grant',
    resourceId: grant.id,
    details: {
      grantNumber: grant.grantNumber,
      terminationDate: termIso,
      vestedFrozenShares: statusAtTerm.vestedShares,
      cancelledReturnedToPool: unvestedToCancel,
      ptepExpiresAt: grant.ptepExpiresAt,
    },
  });
  store.save();
  return {
    grant,
    cancelledReturnedToPool: unvestedToCancel,
    vestedFrozenShares: statusAtTerm.vestedShares,
    ptepExpiresAt: grant.ptepExpiresAt,
  };
}

// --- Exact Fully-Diluted Cap Table Summary ---
function allocateBpsExact(items, keyField) {
  const total = items.reduce((acc, x) => acc + (x[keyField] || 0), 0);
  if (total <= 0) {
    return items.map((x) => ({ ...x, ownershipBps: 0 }));
  }
  const withRaw = items.map((x, idx) => {
    const exact = (x[keyField] * 10000) / total;
    const floored = Math.floor(exact);
    return { idx, item: x, floored, rem: exact - floored };
  });
  let sumFloored = withRaw.reduce((a, b) => a + b.floored, 0);
  let remainder = 10000 - sumFloored;
  const sorted = [...withRaw].sort((a, b) => b.rem - a.rem || a.idx - b.idx);
  for (let i = 0; i < sorted.length && remainder > 0; i += 1) {
    sorted[i].floored += 1;
    remainder -= 1;
  }
  const result = new Array(items.length);
  for (const row of withRaw) {
    result[row.idx] = { ...row.item, ownershipBps: row.floored };
  }
  return result;
}

function buildCapTableSummary(store, asOfIso = null) {
  const asOf = parseIsoDate(asOfIso || new Date().toISOString()).toISOString();
  const pool = getOptionPoolSummary(store);

  const classMap = new Map();
  for (const c of store.state.shareClasses) {
    classMap.set(c.id, {
      ...c,
      issuedShares: 0,
      capitalInvestedCents: 0,
    });
  }

  const shMap = new Map();
  for (const s of store.state.stakeholders) {
    shMap.set(s.id, {
      stakeholderId: s.id,
      name: s.name,
      email: s.email,
      stakeholderType: s.stakeholderType,
      commonShares: 0,
      preferredShares: 0,
      optionsGrantedActive: 0,
      optionsVested: 0,
      optionsExercised: 0,
      totalFullyDilutedShares: 0,
      votingPower: 0,
      capitalInvestedCents: 0,
    });
  }

  for (const h of store.state.holdings) {
    if (h.status !== 'active') continue;
    const cls = classMap.get(h.shareClassId);
    const sh = shMap.get(h.stakeholderId);
    if (cls) {
      cls.issuedShares += h.shares;
      cls.capitalInvestedCents += h.costBasisCents;
    }
    if (sh && cls) {
      if (cls.type === 'preferred') {
        sh.preferredShares += h.shares;
      } else {
        sh.commonShares += h.shares;
      }
      sh.totalFullyDilutedShares += h.shares;
      sh.votingPower += Math.floor((h.shares * (cls.votingMultiplierBps || 10000)) / 10000);
      sh.capitalInvestedCents += h.costBasisCents;
    }
  }

  for (const g of store.state.optionGrants) {
    const sh = shMap.get(g.stakeholderId);
    const vStatus = calculateVestingStatus(g, asOf);
    const activeUnexercised = Math.max(0, g.totalShares - g.exercisedShares - g.cancelledShares);
    if (sh) {
      sh.optionsGrantedActive += activeUnexercised;
      sh.optionsVested += vStatus.vestedShares;
      sh.optionsExercised += g.exercisedShares;
      sh.totalFullyDilutedShares += activeUnexercised;
    }
  }

  const stakeholderRowsRaw = Array.from(shMap.values()).filter((r) => r.totalFullyDilutedShares > 0 || r.optionsExercised > 0);
  // Add Unallocated Option Pool row for full dilution reconciliation
  const allRowsForFd = [
    ...stakeholderRowsRaw,
    {
      stakeholderId: '__UNALLOCATED_OPTION_POOL__',
      name: `${pool.planName} (Unallocated Reserve)`,
      email: '',
      stakeholderType: 'option_pool',
      commonShares: 0,
      preferredShares: 0,
      optionsGrantedActive: 0,
      optionsVested: 0,
      optionsExercised: 0,
      totalFullyDilutedShares: pool.availableShares,
      votingPower: 0,
      capitalInvestedCents: 0,
    },
  ];

  const rowsWithBps = allocateBpsExact(allRowsForFd, 'totalFullyDilutedShares');
  const totalIssuedShares = Array.from(classMap.values()).reduce((a, c) => a + c.issuedShares, 0);
  const totalFullyDilutedShares = totalIssuedShares + pool.grantedUnexercisedShares + pool.availableShares;
  const totalVotingPower = stakeholderRowsRaw.reduce((a, s) => a + s.votingPower, 0);
  const totalCapitalInvestedCents = Array.from(classMap.values()).reduce((a, c) => a + c.capitalInvestedCents, 0);

  const outstandingConvertibles = store.state.convertibles.filter((c) => c.status === 'outstanding');
  const totalConvertiblePrincipalCents = outstandingConvertibles.reduce((a, c) => a + c.principalCents, 0);
  const active409a = getActive409a(store, asOf);

  return {
    asOfDate: asOf,
    companyName: store.state.companyName,
    jurisdiction: store.state.jurisdiction,
    totalIssuedShares,
    totalOptionsGrantedUnexercised: pool.grantedUnexercisedShares,
    totalOptionsAvailablePool: pool.availableShares,
    totalFullyDilutedShares,
    totalVotingPower,
    totalCapitalInvestedCents,
    outstandingConvertiblesCount: outstandingConvertibles.length,
    totalConvertiblePrincipalCents,
    active409a,
    optionPool: pool,
    shareClasses: Array.from(classMap.values()),
    stakeholderRows: rowsWithBps,
  };
}

module.exports = {
  VALID_CLASS_TYPES,
  VALID_STAKEHOLDER_TYPES,
  VALID_GRANT_TYPES,
  assertPositiveInt,
  parseIsoDate,
  fullMonthsBetween,
  addDaysIso,
  addMonthsIso,
  checkNotFrozen,
  createShareClass,
  configureOptionPool,
  getOptionPoolSummary,
  createStakeholder,
  setStakeholderLegalHold,
  record409aValuation,
  getActive409a,
  invalidate409a,
  getClassIssuedShares,
  issueStock,
  calculateVestingStatus,
  buildVestingSchedule,
  grantOptions,
  exerciseOptions,
  terminateOptionGrant,
  allocateBpsExact,
  buildCapTableSummary,
};
