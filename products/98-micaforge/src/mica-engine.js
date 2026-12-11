'use strict';

/**
 * EU Markets in Crypto-Assets Regulation (MiCA — EU 2023/1114)
 * & EU Transfer of Funds Regulation (TFR — EU 2023/1113)
 * Pure deterministic calculation & statutory validation engine (exact BigInt cents/bps).
 */

const CASP_SERVICES = {
  CUSTODY_ADMINISTRATION: {
    code: 'CUSTODY_ADMINISTRATION',
    label: 'Custody and administration of crypto-assets on behalf of clients',
    article: 'Art. 3(1)(16)(a)',
    prudentialClass: 'CLASS_2',
    minCapitalEurCents: '12500000', // EUR 125,000
  },
  TRADING_PLATFORM: {
    code: 'TRADING_PLATFORM',
    label: 'Operation of a trading platform for crypto-assets',
    article: 'Art. 3(1)(16)(b)',
    prudentialClass: 'CLASS_3',
    minCapitalEurCents: '15000000', // EUR 150,000
  },
  EXCHANGE_FOR_FUNDS: {
    code: 'EXCHANGE_FOR_FUNDS',
    label: 'Exchange of crypto-assets for funds',
    article: 'Art. 3(1)(16)(c)',
    prudentialClass: 'CLASS_2',
    minCapitalEurCents: '12500000', // EUR 125,000
  },
  EXCHANGE_FOR_CRYPTO: {
    code: 'EXCHANGE_FOR_CRYPTO',
    label: 'Exchange of crypto-assets for other crypto-assets',
    article: 'Art. 3(1)(16)(d)',
    prudentialClass: 'CLASS_2',
    minCapitalEurCents: '12500000', // EUR 125,000
  },
  EXECUTION_OF_ORDERS: {
    code: 'EXECUTION_OF_ORDERS',
    label: 'Execution of orders for crypto-assets on behalf of clients',
    article: 'Art. 3(1)(16)(e)',
    prudentialClass: 'CLASS_1',
    minCapitalEurCents: '5000000', // EUR 50,000
  },
  PLACING: {
    code: 'PLACING',
    label: 'Placing of crypto-assets',
    article: 'Art. 3(1)(16)(f)',
    prudentialClass: 'CLASS_1',
    minCapitalEurCents: '5000000',
  },
  RECEPTION_TRANSMISSION: {
    code: 'RECEPTION_TRANSMISSION',
    label: 'Reception and transmission of orders for crypto-assets on behalf of clients',
    article: 'Art. 3(1)(16)(g)',
    prudentialClass: 'CLASS_1',
    minCapitalEurCents: '5000000',
  },
  CRYPTO_ADVICE: {
    code: 'CRYPTO_ADVICE',
    label: 'Providing advice on crypto-assets',
    article: 'Art. 3(1)(16)(h)',
    prudentialClass: 'CLASS_1',
    minCapitalEurCents: '5000000',
  },
  PORTFOLIO_MANAGEMENT: {
    code: 'PORTFOLIO_MANAGEMENT',
    label: 'Providing portfolio management on crypto-assets',
    article: 'Art. 3(1)(16)(i)',
    prudentialClass: 'CLASS_1',
    minCapitalEurCents: '5000000',
  },
  TRANSFER_SERVICES: {
    code: 'TRANSFER_SERVICES',
    label: 'Providing transfer services for crypto-assets on behalf of clients',
    article: 'Art. 3(1)(16)(j)',
    prudentialClass: 'CLASS_1',
    minCapitalEurCents: '5000000',
  },
};

const PRUDENTIAL_CLASS_MIN_CENTS = {
  CLASS_1: 5000000n, // EUR 50,000
  CLASS_2: 12500000n, // EUR 125,000
  CLASS_3: 15000000n, // EUR 150,000
};

// EU 2023/1114 Non-Waivable Statutory Prohibitions
const NON_WAIVABLE_PROHIBITIONS = new Set([
  'CLIENT_ASSET_COMMINGLING',
  'RESERVE_UNDERCOLLATERALIZED_BELOW_100PCT',
  'STABLECOIN_INTEREST_GRANTING',
  'SANCTIONED_TRANSFER_RELEASE',
  'MARKET_ABUSE_INSIDER_TRADING',
]);

const ALLOWED_WAIVER_TYPES = new Set([
  'SINGLE_BANK_CONCENTRATION_REBALANCE',
  'WHITEPAPER_ESMA_IXBRL_REMEDIATION',
  'IVMS101_LEGACY_COUNTERPARTY_GRACE',
  'OVERHEAD_CAPITAL_BUFFER_TOPUP',
]);

// ISO 24165 Digital Token Identifier (DTI) 30-char alphabet (digits 0-9 + consonants, excluding vowels A,E,I,O,U,Y)
const DTI_ALPHABET = '0123456789BCDFGHJKLMNPQRSTVWXZ';

// EU MiCA Art. 23 non-EUR ART daily thresholds
const ART_NON_EUR_MAX_DAILY_TX = 1000000n; // 1,000,000 tx/day
const ART_NON_EUR_MAX_DAILY_VOL_CENTS = 20000000000n; // EUR 200,000,000/day

// EU MiCA Art. 43/56 Significance thresholds
const SIGNIFICANT_MAX_HOLDERS = 10000000n; // 10M holders
const SIGNIFICANT_MAX_CAP_CENTS = 500000000000n; // EUR 5B market cap
const SIGNIFICANT_MAX_DAILY_TX = 2500000n; // 2.5M tx/day
const SIGNIFICANT_MAX_DAILY_VOL_CENTS = 50000000000n; // EUR 500M/day

// EU TFR (EU 2023/1113) Art. 14(5) & 16(2) Self-Hosted Wallet threshold: EUR 1,000
const TFR_SELF_HOSTED_THRESHOLD_CENTS = 100000n; // EUR 1,000.00

// Whitepaper mandatory sections per Annex I (OTHER_CRYPTO), Annex II (ART), Annex III (EMT)
const WHITEPAPER_SECTIONS = {
  OTHER_CRYPTO: [
    'PART_A_OFFEROR_INFO',
    'PART_B_ISSUER_INFO',
    'PART_C_TRADING_PLATFORM',
    'PART_D_PROJECT_INFO',
    'PART_E_OFFER_TO_PUBLIC',
    'PART_F_CRYPTO_ASSET_INFO',
    'PART_G_RIGHTS_OBLIGATIONS',
    'PART_H_UNDERLYING_TECH',
    'PART_I_RISKS',
    'PART_J_SUSTAINABILITY_IMPACT',
  ],
  ART: [
    'PART_A_ISSUER_INFO',
    'PART_B_ART_INFO',
    'PART_C_OFFER_ADMISSION',
    'PART_D_RIGHTS_REDEMPTION',
    'PART_E_UNDERLYING_TECH',
    'PART_F_RISKS',
    'PART_G_RESERVE_OF_ASSETS',
    'PART_H_SUSTAINABILITY_IMPACT',
  ],
  EMT: [
    'PART_A_ISSUER_INFO',
    'PART_B_EMT_INFO',
    'PART_C_OFFER_ADMISSION',
    'PART_D_RIGHTS_PAR_REDEMPTION',
    'PART_E_UNDERLYING_TECH',
    'PART_F_RISKS',
    'PART_G_SUSTAINABILITY_IMPACT',
  ],
};

function toBigInt(val, fallback = 0n) {
  if (typeof val === 'bigint') return val;
  if (typeof val === 'number' && Number.isFinite(val)) return BigInt(Math.trunc(val));
  if (typeof val === 'string' && /^-?\d+$/.test(val.trim())) return BigInt(val.trim());
  return fallback;
}

function mod97(numericStr) {
  let rem = 0;
  for (let i = 0; i < numericStr.length; i += 1) {
    rem = (rem * 10 + (numericStr.charCodeAt(i) - 48)) % 97;
  }
  return rem;
}

function leiToNumeric(str) {
  let out = '';
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      out += str[i];
    } else if (code >= 65 && code <= 90) {
      out += String(code - 55);
    } else {
      return null;
    }
  }
  return out;
}

function computeLeiCheckDigits(base18) {
  const clean = String(base18 || '').trim().toUpperCase();
  if (!/^[A-Z0-9]{18}$/.test(clean)) return null;
  const numeric = leiToNumeric(`${clean}00`);
  if (!numeric) return null;
  const check = 98 - mod97(numeric);
  return String(check).padStart(2, '0');
}

function validateLei(lei) {
  const clean = String(lei || '').trim().toUpperCase();
  if (!/^[A-Z0-9]{18}[0-9]{2}$/.test(clean)) {
    return { valid: false, lei: clean, error: 'LEI must be 20 alphanumeric characters ending in 2 check digits (ISO 17442)' };
  }
  const numeric = leiToNumeric(clean);
  if (!numeric) {
    return { valid: false, lei: clean, error: 'LEI contains invalid characters' };
  }
  const rem = mod97(numeric);
  if (rem !== 1) {
    return { valid: false, lei: clean, error: `ISO 17442 Mod-97-10 checksum failed (remainder=${rem}, expected=1)` };
  }
  return { valid: true, lei: clean, louPrefix: clean.slice(0, 4) };
}

function computeDtiCheckChar(base8) {
  const clean = String(base8 || '').trim().toUpperCase();
  if (clean.length !== 8) return null;
  let sum = 0;
  for (let i = 0; i < 8; i += 1) {
    const idx = DTI_ALPHABET.indexOf(clean[i]);
    if (idx === -1) return null;
    // Deterministic positional weighted Mod-30 check character over ISO 24165 30-char alphabet
    sum += idx * (i + 2);
  }
  return DTI_ALPHABET[(30 - (sum % 30)) % 30];
}

function validateDti(dti) {
  const clean = String(dti || '').trim().toUpperCase();
  if (clean.length !== 9) {
    return { valid: false, dti: clean, error: 'ISO 24165 DTI must be exactly 9 characters' };
  }
  for (let i = 0; i < 9; i += 1) {
    if (DTI_ALPHABET.indexOf(clean[i]) === -1) {
      return { valid: false, dti: clean, error: `DTI contains invalid ISO 24165 character "${clean[i]}" (vowels A,E,I,O,U,Y disallowed)` };
    }
  }
  const expected = computeDtiCheckChar(clean.slice(0, 8));
  if (clean[8] !== expected) {
    return { valid: false, dti: clean, error: `ISO 24165 DTI check character mismatch (got ${clean[8]}, expected ${expected})` };
  }
  return { valid: true, dti: clean, base8: clean.slice(0, 8), checkChar: clean[8] };
}

/**
 * Evaluate CASP Prudential Own-Funds (MiCA Art. 67 & Annex IV) and Art. 111 Max Administrative Fine.
 */
function evaluateCaspPrudential(input) {
  const services = Array.isArray(input.services) ? input.services.map((s) => String(s).toUpperCase()) : [];
  if (services.length === 0) {
    return { valid: false, error: 'At least one MiCA Art. 3(1)(16) CASP service is required' };
  }
  const unknown = services.filter((s) => !CASP_SERVICES[s]);
  if (unknown.length > 0) {
    return { valid: false, error: `Unknown CASP services: ${unknown.join(', ')}` };
  }

  let highestClass = 'CLASS_1';
  let classMinimumCents = PRUDENTIAL_CLASS_MIN_CENTS.CLASS_1;
  for (const s of services) {
    const def = CASP_SERVICES[s];
    const minCents = toBigInt(def.minCapitalEurCents);
    if (minCents > classMinimumCents) {
      classMinimumCents = minCents;
      highestClass = def.prudentialClass;
    }
  }

  const fixedOverheadsCents = toBigInt(input.fixedOverheadsEurCents, 0n);
  const availableOwnFundsCents = toBigInt(input.availableOwnFundsEurCents, 0n);
  const annualTurnoverCents = toBigInt(input.annualTurnoverEurCents, 0n);

  // Art. 67(1)(b): one quarter (25%) of the fixed overheads of the preceding year
  const quarterOverheadsCents = fixedOverheadsCents / 4n;
  const requiredOwnFundsCents = classMinimumCents > quarterOverheadsCents ? classMinimumCents : quarterOverheadsCents;
  const bindingDriver = classMinimumCents >= quarterOverheadsCents ? 'ANNEX_IV_MINIMUM' : 'QUARTER_FIXED_OVERHEADS';
  const shortfallCents = availableOwnFundsCents >= requiredOwnFundsCents ? 0n : requiredOwnFundsCents - availableOwnFundsCents;
  const coverageBps = requiredOwnFundsCents > 0n
    ? Number((availableOwnFundsCents * 10000n) / requiredOwnFundsCents)
    : 10000;
  const prudentialCompliant = availableOwnFundsCents >= requiredOwnFundsCents;

  // Art. 111(5) Max Administrative Fine for CASP infringements: max(EUR 5,000,000, 5% of annual turnover)
  const statMinFineCents = 500000000n; // EUR 5,000,000
  const pctFineCents = (annualTurnoverCents * 5n) / 100n;
  const maxArt111FineCents = statMinFineCents > pctFineCents ? statMinFineCents : pctFineCents;

  // Art. 111(5)(c) Stablecoin / Market Abuse elevated fine: max(EUR 15,000,000, 12.5% turnover)
  const elevatedMinFineCents = 1500000000n; // EUR 15,000,000
  const elevatedPctCents = (annualTurnoverCents * 125n) / 1000n;
  const maxElevatedFineCents = elevatedMinFineCents > elevatedPctCents ? elevatedMinFineCents : elevatedPctCents;

  return {
    valid: true,
    prudentialClass: highestClass,
    services,
    classMinimumEurCents: classMinimumCents.toString(),
    quarterFixedOverheadsEurCents: quarterOverheadsCents.toString(),
    requiredOwnFundsEurCents: requiredOwnFundsCents.toString(),
    availableOwnFundsEurCents: availableOwnFundsCents.toString(),
    shortfallEurCents: shortfallCents.toString(),
    coverageBps,
    bindingDriver,
    prudentialCompliant,
    maxArt111FineEurCents: maxArt111FineCents.toString(),
    maxElevatedFineEurCents: maxElevatedFineCents.toString(),
  };
}

/**
 * Evaluate EMT / ART Stablecoin 1:1 Reserve Segregation, 30%/60% EU Credit Institution Cash Floor,
 * Bank Concentration, Art. 40/50 Interest Ban, Art. 43/56 Significance & Art. 23 Non-EUR Cap.
 */
function evaluateTokenReserve(input) {
  const tokenType = String(input.tokenType || 'EMT').toUpperCase();
  if (tokenType !== 'EMT' && tokenType !== 'ART') {
    return { valid: false, error: 'tokenType must be EMT or ART' };
  }
  const referenceCurrency = String(input.referenceCurrency || 'EUR').toUpperCase();
  const circulatingSupplyEurCents = toBigInt(input.circulatingSupplyEurCents, 0n);
  if (circulatingSupplyEurCents <= 0n) {
    return { valid: false, error: 'circulatingSupplyEurCents must be positive' };
  }

  const holdings = Array.isArray(input.holdings) ? input.holdings : [];
  let totalReserveCents = 0n;
  let segregatedCashCents = 0n;
  let hqlaSecuritiesCents = 0n;
  let nonEligibleCents = 0n;
  const bankTotals = new Map();

  for (const h of holdings) {
    const val = toBigInt(h.amountEurCents, 0n);
    if (val < 0n) continue;
    totalReserveCents += val;
    const assetClass = String(h.assetClass || '').toUpperCase();
    const segregated = h.segregated !== false;
    if (assetClass === 'EU_CREDIT_INSTITUTION_DEPOSIT' && segregated) {
      segregatedCashCents += val;
      const bankKey = String(h.custodianLei || h.custodianName || 'UNKNOWN_BANK').toUpperCase();
      bankTotals.set(bankKey, (bankTotals.get(bankKey) || 0n) + val);
    } else if (assetClass === 'HQLA_EU_SOVEREIGN_BOND' && segregated) {
      hqlaSecuritiesCents += val;
    } else {
      nonEligibleCents += val;
    }
  }

  // Significance classification (Art. 43 / Art. 56)
  const holdersCount = toBigInt(input.holdersCount, 0n);
  const dailyTxCount = toBigInt(input.avgDailyTxCount, 0n);
  const dailyVolCents = toBigInt(input.avgDailyVolumeEurCents, 0n);
  const significantCriteriaHit = [];
  if (holdersCount > SIGNIFICANT_MAX_HOLDERS) significantCriteriaHit.push('HOLDERS_OVER_10M');
  if (circulatingSupplyEurCents > SIGNIFICANT_MAX_CAP_CENTS) significantCriteriaHit.push('MARKET_CAP_OVER_5B_EUR');
  if (dailyTxCount > SIGNIFICANT_MAX_DAILY_TX) significantCriteriaHit.push('DAILY_TX_OVER_2_5M');
  if (dailyVolCents > SIGNIFICANT_MAX_DAILY_VOL_CENTS) significantCriteriaHit.push('DAILY_VOL_OVER_500M_EUR');
  const isSignificant = Boolean(input.designatedSignificant) || significantCriteriaHit.length >= 3;

  // Cash floor: 30% standard (3000 bps), 60% significant (6000 bps) per Art. 54 / Art. 36
  const requiredCashFloorBps = isSignificant ? 6000 : 3000;
  const eligibleReserveCents = segregatedCashCents + hqlaSecuritiesCents;
  const backingRatioBps = Number((eligibleReserveCents * 10000n) / circulatingSupplyEurCents);
  const cashRatioBps = totalReserveCents > 0n
    ? Number((segregatedCashCents * 10000n) / totalReserveCents)
    : 0;
  const shortfallCents = eligibleReserveCents >= circulatingSupplyEurCents
    ? 0n
    : circulatingSupplyEurCents - eligibleReserveCents;

  // Bank concentration check (single EU bank max 50% of total cash deposits when >= 2 banks required, or > 60% alert)
  let maxSingleBankCents = 0n;
  let maxSingleBankName = null;
  for (const [bank, amt] of bankTotals.entries()) {
    if (amt > maxSingleBankCents) {
      maxSingleBankCents = amt;
      maxSingleBankName = bank;
    }
  }
  const maxSingleBankBps = totalReserveCents > 0n
    ? Number((maxSingleBankCents * 10000n) / totalReserveCents)
    : 0;
  const singleBankCapBps = isSignificant ? 3500 : 5000;
  const bankConcentrationBreach = bankTotals.size > 0 && maxSingleBankBps > singleBankCapBps;

  // Art. 23 Non-EUR ART daily cap check
  const isNonEurArt = tokenType === 'ART' && referenceCurrency !== 'EUR';
  const art23DailyCapBreached =
    isNonEurArt &&
    (dailyTxCount >= ART_NON_EUR_MAX_DAILY_TX || dailyVolCents >= ART_NON_EUR_MAX_DAILY_VOL_CENTS);

  const offersInterest = Boolean(input.offersInterest);
  const blockers = [];
  if (offersInterest) {
    blockers.push('STABLECOIN_INTEREST_GRANTING: MiCA Art. 40/50 strictly prohibits granting interest on EMT/ART');
  }
  if (backingRatioBps < 10000) {
    blockers.push(`RESERVE_UNDERCOLLATERALIZED: eligible backing ${backingRatioBps} bps < 10000 bps (1:1 floor)`);
  }
  if (cashRatioBps < requiredCashFloorBps) {
    blockers.push(
      `CASH_LIQUIDITY_FLOOR_BREACH: EU credit institution cash ${cashRatioBps} bps < required ${requiredCashFloorBps} bps (${isSignificant ? '60% significant' : '30% standard'})`
    );
  }
  if (nonEligibleCents > 0n) {
    blockers.push(`NON_ELIGIBLE_OR_UNSEGREGATED_ASSETS: ${nonEligibleCents.toString()} EUR cents`);
  }
  if (bankConcentrationBreach) {
    blockers.push(`SINGLE_BANK_CONCENTRATION_BREACH: ${maxSingleBankName} holds ${maxSingleBankBps} bps > cap ${singleBankCapBps} bps`);
  }
  if (art23DailyCapBreached) {
    blockers.push('ART23_NON_EUR_DAILY_CAP_BREACHED: Must halt new issuance (>=1M daily tx or >=EUR 200M daily volume)');
  }

  return {
    valid: true,
    tokenType,
    referenceCurrency,
    isSignificant,
    significantCriteriaHit,
    circulatingSupplyEurCents: circulatingSupplyEurCents.toString(),
    totalReserveEurCents: totalReserveCents.toString(),
    eligibleReserveEurCents: eligibleReserveCents.toString(),
    segregatedCashEurCents: segregatedCashCents.toString(),
    hqlaSecuritiesEurCents: hqlaSecuritiesCents.toString(),
    nonEligibleEurCents: nonEligibleCents.toString(),
    shortfallEurCents: shortfallCents.toString(),
    backingRatioBps,
    cashRatioBps,
    requiredCashFloorBps,
    maxSingleBankName,
    maxSingleBankBps,
    singleBankCapBps,
    bankConcentrationBreach,
    art23DailyCapBreached,
    offersInterest,
    compliant: blockers.length === 0,
    blockers,
  };
}

/**
 * Validate MiCA Crypto-Asset Whitepaper (Art. 6, 19, 51 & Annex I/II/III).
 */
function validateWhitepaper(input) {
  const category = String(input.category || 'OTHER_CRYPTO').toUpperCase();
  const requiredSections = WHITEPAPER_SECTIONS[category];
  if (!requiredSections) {
    return { valid: false, error: 'category must be OTHER_CRYPTO, ART, or EMT' };
  }
  const dtiCheck = validateDti(input.dti);
  const leiCheck = validateLei(input.issuerLei);
  const sections = input.sections && typeof input.sections === 'object' ? input.sections : {};
  const missingSections = [];
  for (const sec of requiredSections) {
    const val = sections[sec];
    if (!val || String(val).trim().length < 10) {
      missingSections.push(sec);
    }
  }
  const blockers = [];
  if (!dtiCheck.valid) blockers.push(`INVALID_ISO24165_DTI: ${dtiCheck.error}`);
  if (!leiCheck.valid) blockers.push(`INVALID_ISSUER_LEI: ${leiCheck.error}`);
  if (missingSections.length > 0) {
    blockers.push(`MISSING_STATUTORY_SECTIONS: ${missingSections.join(', ')}`);
  }
  if (category === 'OTHER_CRYPTO' && !input.retailWithdrawalRight14d) {
    blockers.push('MISSING_ART13_14D_WITHDRAWAL_RIGHT: Retail holders must receive 14-calendar-day withdrawal right');
  }
  if (!input.sustainabilityDisclosure || typeof input.sustainabilityDisclosure.annualEnergyKwh !== 'number') {
    blockers.push('MISSING_SUSTAINABILITY_INDICATOR: Consensus annualEnergyKwh disclosure required (Art. 6(1)(j))');
  }
  if (!input.esmaIxbrlReady) {
    blockers.push('ESMA_IXBRL_FORMAT_PENDING: Machine-readable iXBRL/JSON ESMA register formatting required');
  }

  const completedCount = requiredSections.length - missingSections.length;
  const completenessPct = Math.round((completedCount / requiredSections.length) * 100);

  return {
    valid: true,
    category,
    dtiValid: dtiCheck.valid,
    issuerLeiValid: leiCheck.valid,
    requiredSectionCount: requiredSections.length,
    completedSectionCount: completedCount,
    missingSections,
    completenessPct,
    esmaConformant: blockers.length === 0,
    blockers,
  };
}

/**
 * Evaluate EU TFR (EU 2023/1113) Travel Rule Transfer (IVMS-101, zero de minimis CASP-to-CASP,
 * >EUR 1,000 self-hosted wallet ownership proof, sanctions screening).
 */
function evaluateTravelRuleTransfer(input) {
  const amountEurCents = toBigInt(input.amountEurCents, 0n);
  if (amountEurCents <= 0n) {
    return { valid: false, error: 'amountEurCents must be positive' };
  }
  const counterpartyType = String(input.counterpartyType || 'CASP').toUpperCase();
  if (counterpartyType !== 'CASP' && counterpartyType !== 'SELF_HOSTED') {
    return { valid: false, error: 'counterpartyType must be CASP or SELF_HOSTED' };
  }
  const direction = String(input.direction || 'OUTBOUND').toUpperCase();
  const originator = input.originator && typeof input.originator === 'object' ? input.originator : {};
  const beneficiary = input.beneficiary && typeof input.beneficiary === 'object' ? input.beneficiary : {};

  const missingIvms101 = [];
  if (!originator.name || String(originator.name).trim().length < 2) missingIvms101.push('originator.name');
  if (!originator.dltAddress || String(originator.dltAddress).trim().length < 8) missingIvms101.push('originator.dltAddress');
  // EU TFR Art. 14(1)(d): at least one personal/entity identifier (LEI, nationalId, address, or dob)
  if (!originator.lei && !originator.nationalId && !originator.address && !originator.dateOfBirth) {
    missingIvms101.push('originator.identifier(lei|nationalId|address|dateOfBirth)');
  }
  if (!beneficiary.name || String(beneficiary.name).trim().length < 2) missingIvms101.push('beneficiary.name');
  if (!beneficiary.dltAddress || String(beneficiary.dltAddress).trim().length < 8) missingIvms101.push('beneficiary.dltAddress');
  if (counterpartyType === 'CASP' && (!input.counterpartyCaspLei || !validateLei(input.counterpartyCaspLei).valid)) {
    missingIvms101.push('counterpartyCaspLei(valid ISO 17442 LEI)');
  }

  const requiresSelfHostedProof =
    counterpartyType === 'SELF_HOSTED' && amountEurCents > TFR_SELF_HOSTED_THRESHOLD_CENTS;
  const proofMethod = String(input.selfHostedOwnershipProofMethod || '').toUpperCase();
  const validProofMethod =
    proofMethod === 'AOPP_SIGNED_MESSAGE' ||
    proofMethod === 'SATOSHI_TEST_VERIFIED' ||
    proofMethod === 'EIP191_SIGNED_CHALLENGE';
  const selfHostedProofVerified = Boolean(input.selfHostedOwnershipProofVerified) && validProofMethod;

  const sanctionsHit = Boolean(input.sanctionsHit);
  const blockers = [];
  let decision = 'RELEASE';
  let riskScore = 10;

  if (sanctionsHit) {
    decision = 'BLOCKED_SANCTIONS';
    riskScore = 100;
    blockers.push('EU_SANCTIONS_HIT: Transfer blocked under EU Restrictive Measures & TFR Art. 23');
  } else if (requiresSelfHostedProof && !selfHostedProofVerified) {
    decision = 'HOLD_SELF_HOSTED_PROOF';
    riskScore = 82;
    blockers.push(
      'SELF_HOSTED_OWNERSHIP_PROOF_REQUIRED: Transfer > EUR 1,000 to/from unhosted wallet requires AOPP/EIP-191/Satoshi-Test verification (EU TFR Art. 14(5))'
    );
  } else if (missingIvms101.length > 0) {
    decision = 'HOLD_MISSING_IVMS101';
    riskScore = 70;
    blockers.push(`MISSING_IVMS101_FIELDS: ${missingIvms101.join(', ')}`);
  }

  if (counterpartyType === 'SELF_HOSTED' && !sanctionsHit && decision === 'RELEASE') {
    riskScore = requiresSelfHostedProof ? 30 : 20;
  }

  return {
    valid: true,
    direction,
    counterpartyType,
    amountEurCents: amountEurCents.toString(),
    zeroDeMinimisApplicable: true,
    requiresSelfHostedProof,
    selfHostedProofVerified,
    sanctionsHit,
    missingIvms101,
    decision,
    riskScore,
    tfrCompliant: decision === 'RELEASE',
    blockers,
  };
}

module.exports = {
  CASP_SERVICES,
  PRUDENTIAL_CLASS_MIN_CENTS,
  NON_WAIVABLE_PROHIBITIONS,
  ALLOWED_WAIVER_TYPES,
  WHITEPAPER_SECTIONS,
  DTI_ALPHABET,
  TFR_SELF_HOSTED_THRESHOLD_CENTS,
  toBigInt,
  computeLeiCheckDigits,
  validateLei,
  computeDtiCheckChar,
  validateDti,
  evaluateCaspPrudential,
  evaluateTokenReserve,
  validateWhitepaper,
  evaluateTravelRuleTransfer,
};
