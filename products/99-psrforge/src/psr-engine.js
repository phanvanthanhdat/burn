'use strict';

const IBAN_LENGTHS = {
  AT: 20, BE: 16, BG: 22, CH: 21, CY: 28, CZ: 24, DE: 22, DK: 18,
  EE: 20, ES: 24, FI: 18, FR: 27, GB: 22, GR: 27, HR: 21, HU: 28,
  IE: 22, IS: 26, IT: 27, LI: 21, LT: 20, LU: 20, LV: 21, MC: 27,
  MT: 31, NL: 18, NO: 15, PL: 28, PT: 25, RO: 24, SE: 24, SI: 19,
  SK: 24, SM: 27,
};

const EUROZONE_STATES = new Set([
  'AT', 'BE', 'CY', 'DE', 'EE', 'ES', 'FI', 'FR', 'GR', 'HR',
  'IE', 'IT', 'LT', 'LU', 'LV', 'MT', 'NL', 'PT', 'SI', 'SK',
]);

const PSP_TYPES = {
  CREDIT_INSTITUTION: {
    code: 'CREDIT_INSTITUTION',
    label: 'Credit Institution (CRR Bank)',
    eurozoneReceiveDeadline: '2025-01-09',
    eurozoneSendVopDeadline: '2025-10-09',
    nonEuroReceiveDeadline: '2027-01-09',
    nonEuroSendVopDeadline: '2027-07-09',
  },
  PAYMENT_INSTITUTION: {
    code: 'PAYMENT_INSTITUTION',
    label: 'Payment Institution (PI — SFD Access)',
    eurozoneReceiveDeadline: '2027-04-09',
    eurozoneSendVopDeadline: '2027-04-09',
    nonEuroReceiveDeadline: '2027-04-09',
    nonEuroSendVopDeadline: '2027-07-09',
  },
  E_MONEY_INSTITUTION: {
    code: 'E_MONEY_INSTITUTION',
    label: 'Electronic Money Institution (EMI — SFD Access)',
    eurozoneReceiveDeadline: '2027-04-09',
    eurozoneSendVopDeadline: '2027-04-09',
    nonEuroReceiveDeadline: '2027-04-09',
    nonEuroSendVopDeadline: '2027-07-09',
  },
  NON_EURO_PSP: {
    code: 'NON_EURO_PSP',
    label: 'Non-Eurozone EEA Payment Service Provider',
    eurozoneReceiveDeadline: '2027-01-09',
    eurozoneSendVopDeadline: '2027-07-09',
    nonEuroReceiveDeadline: '2027-01-09',
    nonEuroSendVopDeadline: '2027-07-09',
  },
};

const NON_WAIVABLE_PROHIBITIONS = new Set([
  'ART_5B_FEE_PARITY_BREACH',
  'ART_5C_VOP_FEE_CHARGED',
  'ART_5D_TX_SCREENING_BYPASS',
  'ART_5A_10S_SLA_EXEMPTION',
  'PSR_ART59_IMPERSONATION_REFUND_DENIAL',
  'CONSUMER_VOP_OPTOUT',
]);

const ALLOWED_WAIVER_TYPES = new Set([
  'VOP_LATENCY_DEGRADATION_WINDOW',
  'NON_EURO_MIGRATION_BRIDGE',
  'LEGACY_CORP_API_PARITY_REMEDIATION',
  'ECP_TELECOM_RECOURSE_EXTENSION',
]);

const HONORIFICS = new Set(['MR', 'MRS', 'MS', 'MISS', 'DR', 'PROF', 'HERR', 'FRAU', 'M', 'MME', 'MLLE', 'SIR', 'ING']);
const LEGAL_SUFFIXES = new Set([
  'GMBH', 'AG', 'KG', 'OHG', 'UG', 'SAS', 'SARL', 'SA', 'BV', 'NV',
  'SRL', 'SPA', 'SL', 'LTD', 'LIMITED', 'PLC', 'AB', 'OY', 'OYJ',
  'AS', 'APS', 'SE', 'CO', 'KGAA', 'INC', 'CORP', 'LLC',
]);

const VOP_SLA_MAX_MS = 5000;
const SCT_INST_SLA_MAX_MS = 10000;
const DAILY_SANCTIONS_MAX_HOURS = 24;
const CLOSE_MATCH_THRESHOLD_BPS = 7800;

function toBigIntCents(val) {
  if (typeof val === 'bigint') return val;
  if (typeof val === 'number') {
    if (!Number.isFinite(val)) return 0n;
    return BigInt(Math.trunc(val));
  }
  const s = String(val === null || val === undefined ? '0' : val).trim();
  if (!/^-?\d+$/.test(s)) return 0n;
  return BigInt(s);
}

function mod97NumericString(digits) {
  let rem = 0n;
  for (let i = 0; i < digits.length; i += 1) {
    rem = (rem * 10n + BigInt(digits.charCodeAt(i) - 48)) % 97n;
  }
  return rem;
}

function alphanumericToDigits(str) {
  let out = '';
  for (const ch of str) {
    const code = ch.charCodeAt(0);
    if (code >= 48 && code <= 57) out += ch;
    else if (code >= 65 && code <= 90) out += String(code - 55);
  }
  return out;
}

function validateIban(rawIban) {
  const clean = String(rawIban || '').replace(/\s+/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(clean)) {
    return { valid: false, iban: clean, error: 'INVALID_IBAN_FORMAT' };
  }
  const country = clean.slice(0, 2);
  const expectedLen = IBAN_LENGTHS[country];
  if (!expectedLen) {
    return { valid: false, iban: clean, country, error: 'UNSUPPORTED_SEPA_COUNTRY' };
  }
  if (clean.length !== expectedLen) {
    return {
      valid: false,
      iban: clean,
      country,
      expectedLength: expectedLen,
      actualLength: clean.length,
      error: 'INVALID_IBAN_LENGTH',
    };
  }
  const rearranged = clean.slice(4) + clean.slice(0, 4);
  const numeric = alphanumericToDigits(rearranged);
  const rem = mod97NumericString(numeric);
  if (rem !== 1n) {
    return { valid: false, iban: clean, country, error: 'IBAN_MOD97_CHECK_FAILED' };
  }
  return {
    valid: true,
    iban: clean,
    country,
    eurozone: EUROZONE_STATES.has(country),
    bban: clean.slice(4),
  };
}

function makeIban(countryCode, bbanRaw) {
  const cc = String(countryCode || 'DE').toUpperCase();
  const targetLen = IBAN_LENGTHS[cc];
  if (!targetLen) throw new Error(`Unsupported IBAN country ${cc}`);
  const bbanLen = targetLen - 4;
  const bbanClean = String(bbanRaw || '10000000000000000000').replace(/[^A-Z0-9]/gi, '').toUpperCase();
  const bban = bbanClean.padEnd(bbanLen, '0').slice(0, bbanLen);
  const numeric = alphanumericToDigits(`${bban}${cc}00`);
  const check = 98n - mod97NumericString(numeric);
  return `${cc}${String(check).padStart(2, '0')}${bban}`;
}

function validateBic(rawBic) {
  const clean = String(rawBic || '').replace(/\s+/g, '').toUpperCase();
  if (!/^[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}([A-Z0-9]{3})?$/.test(clean)) {
    return { valid: false, bic: clean, error: 'INVALID_BIC_FORMAT' };
  }
  return {
    valid: true,
    bic: clean,
    bankCode: clean.slice(0, 4),
    country: clean.slice(4, 6),
    locationCode: clean.slice(6, 8),
    branchCode: clean.length === 11 ? clean.slice(8, 11) : 'XXX',
  };
}

function validateLei(rawLei) {
  const clean = String(rawLei || '').trim().toUpperCase();
  if (!/^[A-Z0-9]{18}\d{2}$/.test(clean)) {
    return { valid: false, lei: clean, error: 'INVALID_LEI_FORMAT' };
  }
  const numeric = alphanumericToDigits(clean);
  if (mod97NumericString(numeric) !== 1n) {
    return { valid: false, lei: clean, error: 'LEI_MOD97_CHECK_FAILED' };
  }
  return { valid: true, lei: clean };
}

function makeLei(prefix18) {
  const body = String(prefix18 || '549300PSRFORGE0001').toUpperCase().replace(/[^A-Z0-9]/g, '').padEnd(18, '0').slice(0, 18);
  const numeric = alphanumericToDigits(`${body}00`);
  const check = 98n - mod97NumericString(numeric);
  return `${body}${String(check).padStart(2, '0')}`;
}

function normalizePartyName(name, stripLegal = true) {
  let s = String(name || '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[łŁ]/g, 'L')
    .replace(/[øØ]/g, 'O')
    .replace(/[ß]/g, 'SS')
    .replace(/[æÆ]/g, 'AE')
    .replace(/[œŒ]/g, 'OE')
    .toUpperCase()
    .replace(/[^A-Z0-9\s]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  const tokens = s.split(' ').filter(Boolean);
  const filtered = [];
  for (const tok of tokens) {
    if (HONORIFICS.has(tok)) continue;
    if (stripLegal && LEGAL_SUFFIXES.has(tok)) continue;
    filtered.push(tok);
  }
  const finalTokens = filtered.length > 0 ? filtered : tokens;
  return {
    normalized: finalTokens.join(' '),
    sortedTokens: [...finalTokens].sort().join(' '),
    tokens: finalTokens,
  };
}

function damerauLevenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i += 1) dp[i][0] = i;
  for (let j = 0; j <= n; j += 1) dp[0][j] = j;
  for (let i = 1; i <= m; i += 1) {
    for (let j = 1; j <= n; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + 1);
      }
    }
  }
  return dp[m][n];
}

function jaroWinklerBps(a, b) {
  if (a === b) return 10000;
  if (!a.length || !b.length) return 0;
  const matchDist = Math.max(0, Math.floor(Math.max(a.length, b.length) / 2) - 1);
  const aMatches = new Array(a.length).fill(false);
  const bMatches = new Array(b.length).fill(false);
  let matches = 0;
  for (let i = 0; i < a.length; i += 1) {
    const start = Math.max(0, i - matchDist);
    const end = Math.min(i + matchDist + 1, b.length);
    for (let j = start; j < end; j += 1) {
      if (bMatches[j] || a[i] !== b[j]) continue;
      aMatches[i] = true;
      bMatches[j] = true;
      matches += 1;
      break;
    }
  }
  if (matches === 0) return 0;
  let k = 0;
  let transpositions = 0;
  for (let i = 0; i < a.length; i += 1) {
    if (!aMatches[i]) continue;
    while (!bMatches[k]) k += 1;
    if (a[i] !== b[k]) transpositions += 1;
    k += 1;
  }
  const jaro = (matches / a.length + matches / b.length + (matches - transpositions / 2) / matches) / 3;
  let prefix = 0;
  const maxPrefix = Math.min(4, a.length, b.length);
  for (let i = 0; i < maxPrefix; i += 1) {
    if (a[i] === b[i]) prefix += 1;
    else break;
  }
  const jw = jaro + prefix * 0.1 * (1 - jaro);
  return Math.max(0, Math.min(10000, Math.round(jw * 10000)));
}

function computeNameSimilarityBps(suppliedName, registeredName) {
  const s = normalizePartyName(suppliedName, true);
  const r = normalizePartyName(registeredName, true);
  if (!s.normalized || !r.normalized) {
    return { similarityBps: 0, exactNormalized: false, suppliedNorm: s.normalized, registeredNorm: r.normalized };
  }
  if (s.normalized === r.normalized || s.sortedTokens === r.sortedTokens) {
    return { similarityBps: 10000, exactNormalized: true, suppliedNorm: s.normalized, registeredNorm: r.normalized };
  }
  const maxLenDirect = Math.max(s.normalized.length, r.normalized.length);
  const distDirect = damerauLevenshtein(s.normalized, r.normalized);
  const dlDirectBps = Math.max(0, Math.round(((maxLenDirect - distDirect) / maxLenDirect) * 10000));

  const maxLenSorted = Math.max(s.sortedTokens.length, r.sortedTokens.length);
  const distSorted = damerauLevenshtein(s.sortedTokens, r.sortedTokens);
  const dlSortedBps = Math.max(0, Math.round(((maxLenSorted - distSorted) / maxLenSorted) * 10000));

  const jwDirectBps = jaroWinklerBps(s.normalized, r.normalized);
  const jwSortedBps = jaroWinklerBps(s.sortedTokens, r.sortedTokens);

  const dlBest = Math.max(dlDirectBps, dlSortedBps);
  const jwBest = Math.max(jwDirectBps, jwSortedBps);
  // Weighted blend favoring edit precision so unrelated short names do not false-positive
  const blended = Math.round(dlBest * 0.65 + jwBest * 0.35);

  return {
    similarityBps: Math.max(0, Math.min(9999, blended)),
    exactNormalized: false,
    suppliedNorm: s.normalized,
    registeredNorm: r.normalized,
  };
}

function evaluateFeeParity(input = {}) {
  const schedules = Array.isArray(input.channelSchedules) ? input.channelSchedules : [];
  const violations = [];
  let totalExcessLiabilityEurCents = 0n;
  const evaluatedChannels = [];

  for (const row of schedules) {
    const channel = String(row.channel || 'ONLINE_BANKING').toUpperCase();
    const sctStandard = toBigIntCents(row.sctStandardFeeEurCents);
    const sctInst = toBigIntCents(row.sctInstFeeEurCents);
    const txCount = toBigIntCents(row.monthlyTxCount || 0);
    const delta = sctInst - sctStandard;
    const breach = delta > 0n;
    const channelRestitution = breach ? delta * (txCount > 0n ? txCount : 1n) : 0n;
    if (breach) {
      totalExcessLiabilityEurCents += channelRestitution;
      violations.push({
        code: 'ART_5B_FEE_PARITY_BREACH',
        channel,
        sctStandardFeeEurCents: sctStandard.toString(),
        sctInstFeeEurCents: sctInst.toString(),
        excessPerTxEurCents: delta.toString(),
        restitutionExposureEurCents: channelRestitution.toString(),
      });
    }
    evaluatedChannels.push({
      channel,
      sctStandardFeeEurCents: sctStandard.toString(),
      sctInstFeeEurCents: sctInst.toString(),
      deltaEurCents: delta.toString(),
      compliant: !breach,
    });
  }

  const vopFeeEurCents = toBigIntCents(input.vopFeeEurCents || 0);
  if (vopFeeEurCents > 0n) {
    violations.push({
      code: 'ART_5C_VOP_FEE_CHARGED',
      vopFeeEurCents: vopFeeEurCents.toString(),
      message: 'EU 2024/886 Art. 5c(5) mandates Verification of Payee (VoP) MUST be provided free of charge',
    });
  }

  const payerConfigurableLimitsEnabled = input.payerConfigurableLimitsEnabled !== false;
  if (!payerConfigurableLimitsEnabled) {
    violations.push({
      code: 'ART_5A_4D_PAYER_LIMIT_MISSING',
      message: 'EU 2024/886 Art. 5a(4)(d) requires PSU-configurable per-tx / daily SCT Inst maximum limits',
    });
  }

  return {
    valid: true,
    feeParityCompliant: violations.length === 0,
    vopFreeOfCharge: vopFeeEurCents === 0n,
    payerConfigurableLimitsEnabled,
    channelsEvaluated: evaluatedChannels.length,
    evaluatedChannels,
    totalExcessLiabilityEurCents: totalExcessLiabilityEurCents.toString(),
    violations,
  };
}

function evaluateVopMatch(input = {}) {
  const ibanCheck = validateIban(input.iban);
  const feeCents = toBigIntCents(input.vopFeeEurCents || 0);
  const responseTimeMs = Math.max(0, Number(input.responseTimeMs || 180));
  const payerType = String(input.payerType || 'CONSUMER').toUpperCase();
  const corporateBulkOptOut = Boolean(input.corporateBulkOptOut);
  const accountStatus = String(input.accountStatus || 'ACTIVE').toUpperCase();
  const violations = [];

  if (feeCents > 0n) {
    violations.push('ART_5C_VOP_FEE_CHARGED');
  }
  if (corporateBulkOptOut && payerType === 'CONSUMER') {
    violations.push('CONSUMER_VOP_OPTOUT');
  }

  if (corporateBulkOptOut && payerType === 'CORPORATE') {
    return {
      valid: violations.length === 0,
      iban: ibanCheck.iban,
      ibanValid: ibanCheck.valid,
      outcome: 'OPTED_OUT_CORPORATE_BULK',
      similarityBps: null,
      disclosedPayeeName: null,
      liabilityShiftNotice: 'Corporate PSU opted out under Art. 5c(6) for multi-order package submission',
      slaCompliant: true,
      responseTimeMs,
      vopFeeEurCents: feeCents.toString(),
      violations,
    };
  }

  if (!ibanCheck.valid || accountStatus !== 'ACTIVE' || responseTimeMs > VOP_SLA_MAX_MS) {
    const reason = !ibanCheck.valid
      ? ibanCheck.error
      : accountStatus !== 'ACTIVE'
        ? `ACCOUNT_${accountStatus}`
        : 'EPC_VOP_TIMEOUT_EXCEEDED_5000MS';
    if (responseTimeMs > VOP_SLA_MAX_MS) {
      violations.push('EPC_VOP_SLA_5000MS_BREACH');
    }
    return {
      valid: violations.length === 0,
      iban: ibanCheck.iban,
      ibanValid: ibanCheck.valid,
      outcome: 'VERIFICATION_NOT_POSSIBLE',
      reason,
      similarityBps: 0,
      disclosedPayeeName: null,
      liabilityShiftNotice: 'Payee verification unavailable; warn payer before authorizing credit transfer',
      slaCompliant: responseTimeMs <= VOP_SLA_MAX_MS,
      responseTimeMs,
      vopFeeEurCents: feeCents.toString(),
      violations,
    };
  }

  // Art. 5c(1)(b) Legal-Entity Identifier (LEI / VAT / National Reg ID) deterministic match
  const suppliedLei = input.suppliedLei ? String(input.suppliedLei).trim().toUpperCase() : '';
  const registeredLei = input.registeredLei ? String(input.registeredLei).trim().toUpperCase() : '';
  if (suppliedLei && registeredLei) {
    const leiValid = validateLei(suppliedLei).valid;
    if (leiValid && suppliedLei === registeredLei) {
      return {
        valid: violations.length === 0,
        iban: ibanCheck.iban,
        ibanValid: true,
        outcome: 'MATCH',
        matchBasis: 'ART_5C_1B_LEI_EXACT',
        similarityBps: 10000,
        disclosedPayeeName: null,
        liabilityShiftNotice: 'Exact LEI match confirmed under EU 2024/886 Art. 5c(1)(b)',
        slaCompliant: responseTimeMs <= VOP_SLA_MAX_MS,
        responseTimeMs,
        vopFeeEurCents: feeCents.toString(),
        violations,
      };
    }
    return {
      valid: violations.length === 0,
      iban: ibanCheck.iban,
      ibanValid: true,
      outcome: 'NO_MATCH',
      matchBasis: 'ART_5C_1B_LEI_MISMATCH',
      similarityBps: 0,
      disclosedPayeeName: null,
      liabilityShiftNotice: 'Supplied LEI does not match account holder; do not disclose registered identity',
      slaCompliant: responseTimeMs <= VOP_SLA_MAX_MS,
      responseTimeMs,
      vopFeeEurCents: feeCents.toString(),
      violations,
    };
  }

  const candidateNames = [String(input.registeredName || '')];
  if (Array.isArray(input.registeredAliases)) {
    for (const alias of input.registeredAliases) {
      if (alias) candidateNames.push(String(alias));
    }
  }

  let best = { similarityBps: 0, exactNormalized: false, suppliedNorm: '', registeredNorm: '' };
  let matchedCandidate = String(input.registeredName || '');
  for (const cand of candidateNames) {
    const res = computeNameSimilarityBps(input.suppliedName, cand);
    if (res.similarityBps > best.similarityBps) {
      best = res;
      matchedCandidate = cand;
    }
  }

  let outcome = 'NO_MATCH';
  let disclosedPayeeName = null;
  let liabilityShiftNotice =
    'NO MATCH: Authorizing this transfer may send funds to an unintended recipient. PSP bears no liability if payer overrides warning (except Art. 59 impersonation).';

  if (best.exactNormalized || best.similarityBps === 10000) {
    outcome = 'MATCH';
    disclosedPayeeName = null;
    liabilityShiftNotice = 'Exact IBAN-name match verified under EU 2024/886 Art. 5c(1)(a)';
  } else if (best.similarityBps >= CLOSE_MATCH_THRESHOLD_BPS) {
    outcome = 'CLOSE_MATCH';
    // Art. 5c(1)(a): On CLOSE_MATCH, PSP MUST disclose actual registered payee name
    disclosedPayeeName = String(input.registeredName || matchedCandidate);
    liabilityShiftNotice = `CLOSE MATCH (${(best.similarityBps / 100).toFixed(2)}%): Disclosed registered payee name "${disclosedPayeeName}" prior to payer authorization.`;
  }

  return {
    valid: violations.length === 0,
    iban: ibanCheck.iban,
    ibanValid: true,
    outcome,
    matchBasis: best.exactNormalized ? 'NORMALIZED_EXACT' : 'EPC_SIMILARITY_ENGINE',
    similarityBps: best.similarityBps,
    suppliedNormalized: best.suppliedNorm,
    registeredNormalized: best.registeredNorm,
    disclosedPayeeName,
    liabilityShiftNotice,
    slaCompliant: responseTimeMs <= VOP_SLA_MAX_MS,
    responseTimeMs,
    vopFeeEurCents: feeCents.toString(),
    violations,
  };
}

function evaluateInstantTransfer(input = {}) {
  const amountEurCents = toBigIntCents(input.amountEurCents);
  const feeChargedEurCents = toBigIntCents(input.feeChargedEurCents || 0);
  const standardSctFeeEurCents = toBigIntCents(input.standardSctFeeEurCents || 0);
  const payerMaxLimitEurCents = toBigIntCents(input.payerMaxLimitEurCents || '10000000'); // EUR 100,000 default
  const elapsedMs = Math.max(0, Number(input.elapsedMs || 0));
  const vopOutcome = String(input.vopOutcome || 'MISSING').toUpperCase();
  const payerOverrideConfirmed = Boolean(input.payerOverrideConfirmed);
  const payerIbanCheck = validateIban(input.payerIban);
  const payeeIbanCheck = validateIban(input.payeeIban);
  const perTxSanctionsPerformed = Boolean(input.perTxSanctionsPerformed);
  const violations = [];

  if (!payerIbanCheck.valid) violations.push('INVALID_PAYER_IBAN');
  if (!payeeIbanCheck.valid) violations.push('INVALID_PAYEE_IBAN');
  if (amountEurCents <= 0n) violations.push('INVALID_AMOUNT');
  if (amountEurCents > payerMaxLimitEurCents) violations.push('PAYER_CONFIGURED_LIMIT_EXCEEDED');
  if (feeChargedEurCents > standardSctFeeEurCents) violations.push('ART_5B_FEE_PARITY_BREACH');
  if (elapsedMs > SCT_INST_SLA_MAX_MS) violations.push('ART_5A_10S_SLA_BREACH');
  if (perTxSanctionsPerformed) violations.push('ART_5D_TX_SCREENING_PROHIBITED');

  if (vopOutcome === 'MISSING') {
    violations.push('ART_5C_VOP_NOT_PERFORMED');
  } else if ((vopOutcome === 'NO_MATCH' || vopOutcome === 'CLOSE_MATCH') && !payerOverrideConfirmed) {
    violations.push('ART_5C_VOP_OVERRIDE_UNCONFIRMED');
  }

  let status = 'SETTLED_COMPLIANT';
  if (violations.includes('PAYER_CONFIGURED_LIMIT_EXCEEDED') || violations.includes('ART_5C_VOP_OVERRIDE_UNCONFIRMED')) {
    status = 'REJECTED_PRE_SETTLEMENT';
  } else if (violations.length > 0) {
    status = 'SETTLED_NON_COMPLIANT';
  }

  return {
    valid: violations.length === 0,
    status,
    amountEurCents: amountEurCents.toString(),
    feeChargedEurCents: feeChargedEurCents.toString(),
    standardSctFeeEurCents: standardSctFeeEurCents.toString(),
    feeParityCompliant: feeChargedEurCents <= standardSctFeeEurCents,
    elapsedMs,
    sla10sCompliant: elapsedMs <= SCT_INST_SLA_MAX_MS,
    vopOutcome,
    payerOverrideConfirmed,
    violations,
  };
}

function evaluateDailySanctionsSweep(input = {}) {
  const customers = Array.isArray(input.customers) ? input.customers : [];
  const sanctionsList = Array.isArray(input.sanctionsList) ? input.sanctionsList : [];
  const hoursSincePreviousSweep = Number(input.hoursSincePreviousSweep ?? 23);
  const txScreeningDisabledVerified = input.txScreeningDisabledVerified !== false;
  const triggeredByListUpdate = Boolean(input.triggeredByListUpdate);
  const violations = [];

  if (!txScreeningDisabledVerified) {
    violations.push('ART_5D_TX_SCREENING_BYPASS');
  }
  if (!Number.isFinite(hoursSincePreviousSweep) || hoursSincePreviousSweep > DAILY_SANCTIONS_MAX_HOURS) {
    violations.push('ART_5D_DAILY_SWEEP_OVERDUE');
  }

  const hits = [];
  for (const cust of customers) {
    const custName = String(cust.name || '');
    const custLei = String(cust.lei || '').toUpperCase();
    for (const s of sanctionsList) {
      const sName = String(s.name || '');
      const sLei = String(s.lei || '').toUpperCase();
      let matched = false;
      let matchScoreBps = 0;
      let reason = '';
      if (custLei && sLei && custLei === sLei) {
        matched = true;
        matchScoreBps = 10000;
        reason = 'EU_SANCTIONS_LEI_EXACT';
      } else {
        const sim = computeNameSimilarityBps(custName, sName);
        if (sim.similarityBps >= 8800) {
          matched = true;
          matchScoreBps = sim.similarityBps;
          reason = sim.exactNormalized ? 'EU_SANCTIONS_NAME_EXACT' : 'EU_SANCTIONS_NAME_FUZZY';
        }
      }
      if (matched) {
        hits.push({
          customerId: cust.id || cust.iban || 'UNKNOWN',
          customerName: custName,
          sanctionedEntityId: s.id || 'EU-CFSP',
          sanctionedName: sName,
          regulationRef: s.regulationRef || 'Council Reg (EU) 269/2014',
          matchScoreBps,
          reason,
          actionTaken: 'ACCOUNT_FROZEN_NO_SCT_INST',
        });
      }
    }
  }

  return {
    valid: violations.length === 0,
    art5dCompliant: violations.length === 0,
    totalCustomersScreened: customers.length,
    sanctionsEntriesChecked: sanctionsList.length,
    hitsDetected: hits.length,
    accountsFrozenCount: hits.length,
    hoursSincePreviousSweep,
    txScreeningDisabledVerified,
    triggeredByListUpdate,
    hits,
    violations,
  };
}

function addBusinessDays(isoDate, businessDays) {
  const d = new Date(isoDate);
  let added = 0;
  while (added < businessDays) {
    d.setUTCDate(d.getUTCDate() + 1);
    const day = d.getUTCDay();
    if (day !== 0 && day !== 6) added += 1;
  }
  return d.toISOString();
}

function evaluateAppFraudClaim(input = {}) {
  const amountEurCents = toBigIntCents(input.amountEurCents);
  const fraudScenario = String(input.fraudScenario || 'BANK_IMPERSONATION').toUpperCase();
  const payerType = String(input.payerType || 'CONSUMER').toUpperCase();
  const vopPerformed = input.vopPerformed !== false;
  const vopMisreported = Boolean(input.vopMisreported);
  const vopOutcome = String(input.vopOutcome || 'MATCH').toUpperCase();
  const payerOverrodeNoMatch = Boolean(input.payerOverrodeNoMatch);
  const grossNegligenceProven = Boolean(input.grossNegligenceProven);
  const policeReportFiled = Boolean(input.policeReportFiled);
  const ecpNotified = Boolean(input.ecpNotified);
  const reportedAt = input.reportedAt || new Date().toISOString();
  const statutoryRefundDueAt = addBusinessDays(reportedAt, 10);

  let liabilityParty = 'PAYER_LIABLE';
  let refundEurCents = 0n;
  let legalBasis = 'PSR Art. 57 — Authorized transaction with compliant VoP warning';
  let ecpRecourseEligible = false;

  if (!vopPerformed || vopMisreported) {
    // Strict PSP liability under EU 2024/886 Art. 5c(8) & PSR Art. 57
    liabilityParty = 'PSP_LIABLE_VOP_DEFECT';
    refundEurCents = amountEurCents;
    legalBasis = 'EU 2024/886 Art. 5c(8) & PSR Art. 57 — Strict PSP Liability for VoP Omission/Misreporting';
  } else if (fraudScenario === 'BANK_IMPERSONATION' && payerType === 'CONSUMER') {
    if (grossNegligenceProven) {
      liabilityParty = 'PAYER_LIABLE_GROSS_NEGLIGENCE';
      refundEurCents = 0n;
      legalBasis = 'PSR Art. 59(2) — Gross Negligence Proven by PSP (Burden of Proof Satisfied)';
    } else if (!policeReportFiled) {
      liabilityParty = 'PENDING_POLICE_REPORT';
      refundEurCents = amountEurCents;
      legalBasis = 'PSR Art. 59(1) — Impersonation Fraud Eligible; Police Report Required Before Payout';
      ecpRecourseEligible = true;
    } else {
      liabilityParty = 'PSP_LIABLE_IMPERSONATION';
      refundEurCents = amountEurCents;
      legalBasis = 'PSR Art. 59(1) — Mandatory 10-Business-Day Consumer Bank-Impersonation Refund';
      ecpRecourseEligible = true;
    }
  } else if (vopOutcome === 'NO_MATCH' && payerOverrodeNoMatch) {
    liabilityParty = 'PAYER_LIABLE_VOP_OVERRIDE';
    refundEurCents = 0n;
    legalBasis = 'EU 2024/886 Art. 5c(8) — Payer Explicitly Overrode VoP NO_MATCH Warning';
  }

  // Balanced Double-Entry IFRS/GAAP Journal Entries (exact BigInt cents, zero drift)
  const journalEntries = [];
  if (refundEurCents > 0n) {
    const debitAccount =
      liabilityParty === 'PSP_LIABLE_VOP_DEFECT'
        ? '5420 VoP Operational Defect Loss'
        : '5410 APP Impersonation Fraud Reimbursement Expense';
    journalEntries.push(
      { account: debitAccount, side: 'DEBIT', amountEurCents: refundEurCents.toString() },
      { account: '2150 PSU Fraud Reimbursement Payable', side: 'CREDIT', amountEurCents: refundEurCents.toString() }
    );
  }
  const totalDebits = journalEntries
    .filter((j) => j.side === 'DEBIT')
    .reduce((acc, j) => acc + toBigIntCents(j.amountEurCents), 0n);
  const totalCredits = journalEntries
    .filter((j) => j.side === 'CREDIT')
    .reduce((acc, j) => acc + toBigIntCents(j.amountEurCents), 0n);

  return {
    valid: amountEurCents > 0n && totalDebits === totalCredits,
    amountEurCents: amountEurCents.toString(),
    fraudScenario,
    payerType,
    liabilityParty,
    refundEurCents: refundEurCents.toString(),
    legalBasis,
    statutoryRefundDueAt,
    policeReportFiled,
    ecpRecourseEligible,
    ecpNotified,
    journalEntries,
    journalBalanced: totalDebits === totalCredits,
    totalDebitsEurCents: totalDebits.toString(),
    totalCreditsEurCents: totalCredits.toString(),
  };
}

module.exports = {
  IBAN_LENGTHS,
  EUROZONE_STATES,
  PSP_TYPES,
  NON_WAIVABLE_PROHIBITIONS,
  ALLOWED_WAIVER_TYPES,
  VOP_SLA_MAX_MS,
  SCT_INST_SLA_MAX_MS,
  DAILY_SANCTIONS_MAX_HOURS,
  CLOSE_MATCH_THRESHOLD_BPS,
  toBigIntCents,
  validateIban,
  makeIban,
  validateBic,
  validateLei,
  makeLei,
  normalizePartyName,
  computeNameSimilarityBps,
  evaluateFeeParity,
  evaluateVopMatch,
  evaluateInstantTransfer,
  evaluateDailySanctionsSweep,
  evaluateAppFraudClaim,
};
