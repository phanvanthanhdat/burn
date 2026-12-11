'use strict';

const {
  randomId,
  toBigIntCents,
  actorLabel,
  actorIdentity,
  resolveRegionForCountry,
  signCertificate,
  appendAudit,
  TERRITORY_REGIONS,
} = require('./security');

const VALID_IP_TYPES = new Set([
  'SOFTWARE_SDK',
  'VIDEO_GAME',
  'PATENT_FRAND',
  'CONSUMER_BRAND',
  'MUSIC_CATALOG',
  'PUBLISHING_BOOK',
]);

const VALID_BASIS = new Set(['GROSS_SALES', 'NET_RECEIPTS', 'PER_UNIT_FIXED']);
const VALID_TIER_MODES = new Set(['MARGINAL', 'RETROACTIVE_CLIFF', 'FLAT']);
const VALID_CHANNELS = new Set(['DIRECT', 'APP_STORE', 'STEAM', 'OEM_EMBEDDED', 'RETAIL', 'SAAS_RESELLER']);

// Standard US IP Royalty Treaty Rates (in bps) when valid non-expired W-8BEN / W-8BEN-E is on file
const US_ROYALTY_TREATY_RATE_BPS = {
  US: 0,
  JP: 0, // US-Japan Tax Treaty Art. 12
  DE: 0, // US-Germany Tax Treaty Art. 12
  GB: 0, // US-UK Tax Treaty Art. 12
  IE: 0,
  NL: 0,
  FR: 0,
  SE: 0,
  CH: 0,
  CA: 0, // Software/copyright royalties 0% under Art. XII
  AU: 500, // 5%
  SG: 3000, // No US income tax treaty -> statutory 30%
  VN: 1000, // 10% reference bilateral rate (or 30% statutory fallback without W-8BEN-E)
  IN: 1500, // 15%
  KR: 1000, // 10%
};

function getLicensorWhtProfile(licensor, nowIso = new Date().toISOString()) {
  const country = String(licensor.country || 'US').toUpperCase();
  const nowMs = Date.parse(nowIso);
  if (country === 'US') {
    const hasW9 = Boolean(licensor.w9OnFile);
    return {
      country,
      taxFormType: 'W-9',
      formValid: hasW9,
      expired: false,
      whtRateBps: hasW9 ? 0 : 2400, // 24% IRS backup withholding if W-9 missing
      statutoryFallback: !hasW9,
      reason: hasW9 ? 'US_W9_VALID_EXEMPT' : 'US_W9_MISSING_24PCT_BACKUP_WHT',
    };
  }
  const hasW8 = Boolean(licensor.w8BenOnFile);
  const expMs = licensor.w8BenExpiresAt ? Date.parse(licensor.w8BenExpiresAt) : NaN;
  const expired = hasW8 && Number.isFinite(expMs) && expMs < nowMs;
  const valid = hasW8 && !expired;
  if (!valid) {
    return {
      country,
      taxFormType: 'W-8BEN-E',
      formValid: false,
      expired,
      whtRateBps: 3000, // Statutory 30% IRC §1441/§1442 NRA withholding
      statutoryFallback: true,
      reason: expired ? 'W8BEN_EXPIRED_30PCT_STATUTORY_WHT' : 'W8BEN_MISSING_30PCT_STATUTORY_WHT',
    };
  }
  const customRate = licensor.taxTreatyRateBps !== undefined && licensor.taxTreatyRateBps !== null
    ? Number(licensor.taxTreatyRateBps)
    : (US_ROYALTY_TREATY_RATE_BPS[country] !== undefined ? US_ROYALTY_TREATY_RATE_BPS[country] : 3000);
  return {
    country,
    taxFormType: 'W-8BEN-E',
    formValid: true,
    expired: false,
    whtRateBps: Math.max(0, Math.min(3000, Math.trunc(customRate))),
    statutoryFallback: false,
    reason: `TREATY_RATE_APPLIED_${country}`,
  };
}

function lintAgreement(input) {
  const findings = [];
  const errors = [];
  const warnings = [];

  const ipType = String(input.ipType || '').toUpperCase();
  if (!VALID_IP_TYPES.has(ipType)) {
    errors.push({ code: 'INVALID_IP_TYPE', message: `Unsupported IP type: ${ipType || '(empty)'}` });
  }

  const basis = String(input.calculationBasis || 'NET_RECEIPTS').toUpperCase();
  if (!VALID_BASIS.has(basis)) {
    errors.push({ code: 'INVALID_CALCULATION_BASIS', message: `Invalid calculationBasis: ${basis}` });
  }

  const tierMode = String(input.tierMode || 'MARGINAL').toUpperCase();
  if (!VALID_TIER_MODES.has(tierMode)) {
    errors.push({ code: 'INVALID_TIER_MODE', message: `Invalid tierMode: ${tierMode}` });
  }

  const effFrom = Date.parse(input.effectiveFrom || '');
  const effTo = Date.parse(input.effectiveTo || '');
  if (!Number.isFinite(effFrom) || !Number.isFinite(effTo) || effTo <= effFrom) {
    errors.push({ code: 'INVALID_EFFECTIVE_WINDOW', message: 'effectiveTo must be strictly after effectiveFrom' });
  }

  const maxDeductionCapBps = Number(input.maxDeductionCapBps ?? 2500);
  if (!Number.isInteger(maxDeductionCapBps) || maxDeductionCapBps < 0 || maxDeductionCapBps > 6000) {
    errors.push({ code: 'DEDUCTION_CAP_OUT_OF_RANGE', message: 'maxDeductionCapBps must be integer 0..6000 (0%..60%)' });
  } else if (maxDeductionCapBps > 4000) {
    warnings.push({ code: 'HIGH_DEDUCTION_CAP', message: `Deduction cap ${maxDeductionCapBps} bps exceeds 40% industry norm` });
  }

  const recoupmentRateBps = Number(input.recoupmentRateBps ?? 10000);
  if (!Number.isInteger(recoupmentRateBps) || recoupmentRateBps < 0 || recoupmentRateBps > 10000) {
    errors.push({ code: 'INVALID_RECOUPMENT_RATE', message: 'recoupmentRateBps must be integer 0..10000' });
  }

  const reserveForReturnsBps = Number(input.reserveForReturnsBps ?? 0);
  if (!Number.isInteger(reserveForReturnsBps) || reserveForReturnsBps < 0 || reserveForReturnsBps > 5000) {
    errors.push({ code: 'INVALID_RESERVE_BPS', message: 'reserveForReturnsBps must be integer 0..5000 (0%..50%)' });
  }

  const underpaymentPenaltyThresholdBps = Number(input.underpaymentPenaltyThresholdBps ?? 500);
  if (!Number.isInteger(underpaymentPenaltyThresholdBps) || underpaymentPenaltyThresholdBps < 100 || underpaymentPenaltyThresholdBps > 2500) {
    errors.push({ code: 'INVALID_AUDIT_THRESHOLD', message: 'underpaymentPenaltyThresholdBps must be integer 100..2500' });
  }

  // Validate territory intersections
  const allowed = Array.isArray(input.allowedCountries) ? input.allowedCountries.map((c) => String(c).toUpperCase()) : [];
  const excluded = Array.isArray(input.excludedCountries) ? input.excludedCountries.map((c) => String(c).toUpperCase()) : [];
  const overlap = allowed.filter((c) => excluded.includes(c));
  if (overlap.length > 0) {
    errors.push({
      code: 'TERRITORY_CONTRADICTION',
      message: `Countries listed in both allowedCountries and excludedCountries: ${overlap.join(', ')}`,
    });
  }

  // Validate channels
  const channels = Array.isArray(input.channels) && input.channels.length > 0
    ? input.channels.map((c) => String(c).toUpperCase())
    : ['DIRECT'];
  for (const ch of channels) {
    if (!VALID_CHANNELS.has(ch)) {
      errors.push({ code: 'INVALID_CHANNEL', message: `Unsupported sales channel: ${ch}` });
    }
  }

  // Validate cross-collateralization clause
  const crossAllowed = Boolean(input.crossCollateralAllowed);
  const crossGroup = input.crossCollateralGroupId ? String(input.crossCollateralGroupId).trim() : null;
  if (crossGroup && !crossAllowed) {
    errors.push({
      code: 'CROSS_COLLATERAL_CONSENT_REQUIRED',
      message: 'crossCollateralGroupId cannot be set unless crossCollateralAllowed is explicitly true',
    });
  }
  if (crossAllowed && !crossGroup) {
    errors.push({
      code: 'CROSS_COLLATERAL_GROUP_MISSING',
      message: 'crossCollateralGroupId is required when crossCollateralAllowed is true',
    });
  }

  // Validate tiers or per-unit rate
  if (basis === 'PER_UNIT_FIXED') {
    try {
      const perUnit = toBigIntCents(input.perUnitRateCents ?? 0, 'perUnitRateCents');
      if (perUnit <= 0n) {
        errors.push({ code: 'INVALID_PER_UNIT_RATE', message: 'perUnitRateCents must be > 0 for PER_UNIT_FIXED basis' });
      }
    } catch {
      errors.push({ code: 'INVALID_PER_UNIT_RATE', message: 'perUnitRateCents must be a positive integer' });
    }
  } else {
    const tiers = Array.isArray(input.tiers) ? input.tiers : [];
    if (tiers.length === 0) {
      errors.push({ code: 'TIERS_REQUIRED', message: 'At least one royalty tier is required' });
    } else {
      let prevMax = null;
      for (let i = 0; i < tiers.length; i++) {
        const t = tiers[i];
        const minC = Number(t.minCents);
        const maxC = t.maxCents === null || t.maxCents === undefined ? null : Number(t.maxCents);
        const rate = Number(t.rateBps);
        if (!Number.isInteger(minC) || minC < 0) {
          errors.push({ code: 'TIER_MIN_INVALID', message: `Tier #${i + 1} minCents must be non-negative integer` });
        }
        if (maxC !== null && (!Number.isInteger(maxC) || maxC <= minC)) {
          errors.push({ code: 'TIER_MAX_INVALID', message: `Tier #${i + 1} maxCents must be > minCents or null` });
        }
        if (!Number.isInteger(rate) || rate <= 0 || rate > 10000) {
          errors.push({ code: 'TIER_RATE_INVALID', message: `Tier #${i + 1} rateBps must be integer 1..10000` });
        }
        if (i === 0 && minC !== 0) {
          errors.push({ code: 'TIER_MUST_START_AT_ZERO', message: 'First royalty tier must start at minCents = 0' });
        }
        if (i > 0) {
          if (prevMax === null) {
            errors.push({ code: 'TIER_AFTER_UNBOUNDED', message: `Tier #${i + 1} follows an unbounded tier` });
          } else if (minC < prevMax) {
            errors.push({ code: 'TIER_OVERLAP', message: `Tier #${i + 1} minCents (${minC}) overlaps prior maxCents (${prevMax})` });
          } else if (minC > prevMax) {
            errors.push({ code: 'TIER_GAP', message: `Tier #${i + 1} minCents (${minC}) leaves an uncovered gap after (${prevMax})` });
          }
        }
        prevMax = maxC;
      }
      if (prevMax !== null) {
        warnings.push({ code: 'TOP_TIER_BOUNDED', message: 'Top tier has finite maxCents; sales above cap use top tier rate' });
      }
    }
  }

  // Validate co-licensor splits
  const splits = Array.isArray(input.splits) && input.splits.length > 0 ? input.splits : null;
  if (splits) {
    let totalBps = 0;
    const seen = new Set();
    for (const s of splits) {
      const share = Number(s.shareBps);
      if (!Number.isInteger(share) || share <= 0 || share > 10000) {
        errors.push({ code: 'SPLIT_SHARE_INVALID', message: `Split payee ${s.payeeName || s.payeeId} shareBps must be 1..10000` });
      } else {
        totalBps += share;
      }
      const pid = String(s.payeeId || '').trim();
      if (!pid || seen.has(pid)) {
        errors.push({ code: 'SPLIT_PAYEE_DUPLICATE_OR_EMPTY', message: 'Each split payee must have a unique non-empty payeeId' });
      }
      seen.add(pid);
    }
    if (totalBps !== 10000) {
      errors.push({ code: 'SPLIT_SUM_INVALID', message: `Co-licensor splits sum to ${totalBps} bps; must equal exactly 10000 bps (100.00%)` });
    }
  }

  for (const e of errors) findings.push({ severity: 'ERROR', ...e });
  for (const w of warnings) findings.push({ severity: 'WARNING', ...w });

  return {
    passed: errors.length === 0,
    errorCount: errors.length,
    warningCount: warnings.length,
    errors,
    warnings,
    findings,
  };
}

function createLicensor(state, actor, input) {
  const legalName = String(input.legalName || '').trim();
  const email = String(input.email || '').trim().toLowerCase();
  const country = String(input.country || 'US').trim().toUpperCase();
  if (!legalName || !email || !/^[A-Z]{2}$/.test(country)) {
    const err = new Error('legalName, valid email, and ISO-2 country code are required');
    err.status = 400;
    err.code = 'INVALID_LICENSOR_INPUT';
    throw err;
  }
  const licensor = {
    id: input.id || randomId('lic'),
    legalName,
    email,
    country,
    region: input.region ? String(input.region).toUpperCase() : resolveRegionForCountry(country),
    entityType: String(input.entityType || 'STUDIO').toUpperCase(),
    defaultCurrency: String(input.defaultCurrency || 'USD').toUpperCase(),
    w9OnFile: country === 'US' ? Boolean(input.w9OnFile ?? true) : false,
    w8BenOnFile: country !== 'US' ? Boolean(input.w8BenOnFile ?? false) : false,
    w8BenExpiresAt: input.w8BenExpiresAt || null,
    taxTreatyRateBps: input.taxTreatyRateBps !== undefined && input.taxTreatyRateBps !== null
      ? Number(input.taxTreatyRateBps)
      : (US_ROYALTY_TREATY_RATE_BPS[country] ?? 3000),
    payoutMethod: String(input.payoutMethod || 'WIRE_SWIFT').toUpperCase(),
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.licensors)) state.licensors = [];
  state.licensors.push(licensor);
  appendAudit(state, {
    action: 'licensor.created',
    actor,
    licensorId: licensor.id,
    targetId: licensor.id,
    details: { legalName: licensor.legalName, country: licensor.country, region: licensor.region },
  });
  return licensor;
}

function createAgreement(state, actor, input) {
  if (state.governance && state.governance.auditFreezeActive) {
    const err = new Error('Global Royalty Audit Freeze is active; new agreements cannot be created');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  const licensor = (state.licensors || []).find((l) => l.id === input.licensorId);
  if (!licensor) {
    const err = new Error(`Licensor not found: ${input.licensorId}`);
    err.status = 404;
    err.code = 'LICENSOR_NOT_FOUND';
    throw err;
  }

  const lint = lintAgreement(input);
  if (!lint.passed) {
    const err = new Error(`Agreement failed static linter: ${lint.errors.map((e) => e.code).join(', ')}`);
    err.status = 409;
    err.code = 'AGREEMENT_LINT_FAILED';
    err.details = lint;
    throw err;
  }

  const advanceCents = Number(toBigIntCents(input.advanceCents ?? 0, 'advanceCents'));
  const minimumGuaranteeCents = Number(toBigIntCents(input.minimumGuaranteeCents ?? 0, 'minimumGuaranteeCents'));
  const perUnitRateCents = Number(toBigIntCents(input.perUnitRateCents ?? 0, 'perUnitRateCents'));
  if (advanceCents < 0 || minimumGuaranteeCents < 0) {
    const err = new Error('advanceCents and minimumGuaranteeCents must be non-negative');
    err.status = 400;
    err.code = 'INVALID_MONEY_AMOUNT';
    throw err;
  }

  const splits = Array.isArray(input.splits) && input.splits.length > 0
    ? input.splits.map((s) => ({
      payeeId: String(s.payeeId),
      payeeName: String(s.payeeName || s.payeeId),
      shareBps: Number(s.shareBps),
    }))
    : [{ payeeId: licensor.id, payeeName: licensor.legalName, shareBps: 10000 }];

  const agreement = {
    id: input.id || randomId('agr'),
    licensorId: licensor.id,
    title: String(input.title || 'IP License Agreement').trim(),
    ipType: String(input.ipType || 'SOFTWARE_SDK').toUpperCase(),
    calculationBasis: String(input.calculationBasis || 'NET_RECEIPTS').toUpperCase(),
    tierMode: String(input.tierMode || 'MARGINAL').toUpperCase(),
    tiers: Array.isArray(input.tiers) ? input.tiers.map((t) => ({
      minCents: Number(t.minCents),
      maxCents: t.maxCents === null || t.maxCents === undefined ? null : Number(t.maxCents),
      rateBps: Number(t.rateBps),
    })) : [],
    perUnitRateCents,
    maxDeductionCapBps: Number(input.maxDeductionCapBps ?? 2500),
    currency: String(input.currency || 'USD').toUpperCase(),
    territoryScope: String(input.territoryScope || 'GLOBAL').toUpperCase(),
    allowedCountries: Array.isArray(input.allowedCountries) ? input.allowedCountries.map((c) => String(c).toUpperCase()) : [],
    excludedCountries: Array.isArray(input.excludedCountries) ? input.excludedCountries.map((c) => String(c).toUpperCase()) : [],
    channels: Array.isArray(input.channels) && input.channels.length > 0
      ? input.channels.map((c) => String(c).toUpperCase())
      : ['DIRECT'],
    advanceCents,
    unrecoupedAdvanceCents: advanceCents,
    minimumGuaranteeCents,
    recoupmentRateBps: Number(input.recoupmentRateBps ?? 10000),
    crossCollateralAllowed: Boolean(input.crossCollateralAllowed),
    crossCollateralGroupId: input.crossCollateralGroupId ? String(input.crossCollateralGroupId).trim() : null,
    reserveForReturnsBps: Number(input.reserveForReturnsBps ?? 0),
    reserveHoldPeriods: Number(input.reserveHoldPeriods ?? 2),
    auditLookbackYears: Number(input.auditLookbackYears ?? 3),
    underpaymentPenaltyThresholdBps: Number(input.underpaymentPenaltyThresholdBps ?? 500),
    splits,
    effectiveFrom: input.effectiveFrom,
    effectiveTo: input.effectiveTo,
    status: 'DRAFT',
    lintReport: lint,
    preparedBy: actorLabel(actor),
    preparedByIdentity: actorIdentity(actor),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
    createdAt: new Date().toISOString(),
  };

  if (!Array.isArray(state.agreements)) state.agreements = [];
  state.agreements.push(agreement);
  appendAudit(state, {
    action: 'agreement.created',
    actor,
    licensorId: licensor.id,
    targetId: agreement.id,
    details: { title: agreement.title, ipType: agreement.ipType, tierMode: agreement.tierMode },
  });
  return agreement;
}

function certifyAgreement(state, actor, agreementId) {
  if (state.governance && state.governance.auditFreezeActive) {
    const err = new Error('Global Royalty Audit Freeze is active; agreement certification blocked');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  const agr = (state.agreements || []).find((a) => a.id === agreementId);
  if (!agr) {
    const err = new Error(`Agreement not found: ${agreementId}`);
    err.status = 404;
    err.code = 'AGREEMENT_NOT_FOUND';
    throw err;
  }
  if (agr.status === 'ACTIVE') {
    const err = new Error('Agreement is already certified and ACTIVE');
    err.status = 409;
    err.code = 'AGREEMENT_ALREADY_CERTIFIED';
    throw err;
  }
  const certifierId = actorIdentity(actor);
  if (agr.preparedByIdentity && certifierId === agr.preparedByIdentity) {
    const err = new Error('Dual-Control Segregation of Duties violation: preparer cannot certify own IP agreement');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const lint = lintAgreement(agr);
  if (!lint.passed) {
    const err = new Error('Agreement no longer passes static lint checks');
    err.status = 409;
    err.code = 'AGREEMENT_LINT_FAILED';
    err.details = lint;
    throw err;
  }

  agr.status = 'ACTIVE';
  agr.certifiedBy = actorLabel(actor);
  agr.certifiedAt = new Date().toISOString();
  const cert = signCertificate(state, 'RFAG1', {
    agreementId: agr.id,
    licensorId: agr.licensorId,
    title: agr.title,
    ipType: agr.ipType,
    calculationBasis: agr.calculationBasis,
    tierMode: agr.tierMode,
    advanceCents: agr.advanceCents,
    minimumGuaranteeCents: agr.minimumGuaranteeCents,
    crossCollateralAllowed: agr.crossCollateralAllowed,
    crossCollateralGroupId: agr.crossCollateralGroupId,
    preparedBy: agr.preparedBy,
    certifiedBy: agr.certifiedBy,
  });
  agr.certificate = cert;

  appendAudit(state, {
    action: 'agreement.certified',
    actor,
    licensorId: agr.licensorId,
    targetId: agr.id,
    details: { certKid: cert.kid, payloadSha256: cert.payloadSha256 },
  });
  return agr;
}

function isCountryPermittedByAgreement(agreement, countryCode) {
  const cc = String(countryCode || '').toUpperCase();
  if (Array.isArray(agreement.excludedCountries) && agreement.excludedCountries.includes(cc)) {
    return false;
  }
  if (Array.isArray(agreement.allowedCountries) && agreement.allowedCountries.length > 0) {
    return agreement.allowedCountries.includes(cc);
  }
  const scope = String(agreement.territoryScope || 'GLOBAL').toUpperCase();
  if (scope === 'GLOBAL') return true;
  if (TERRITORY_REGIONS[scope]) {
    return TERRITORY_REGIONS[scope].has(cc);
  }
  return cc === scope;
}

module.exports = {
  VALID_IP_TYPES,
  VALID_BASIS,
  VALID_TIER_MODES,
  VALID_CHANNELS,
  US_ROYALTY_TREATY_RATE_BPS,
  getLicensorWhtProfile,
  lintAgreement,
  createLicensor,
  createAgreement,
  certifyAgreement,
  isCountryPermittedByAgreement,
};
