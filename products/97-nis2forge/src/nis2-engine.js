'use strict';

// EU NIS2 Directive — Directive (EU) 2022/2555 & Implementing Regulation (EU) 2024/2690
// Zero-dependency deterministic statutory engine with exact BigInt integer-cent & bps math.

const EU27_MEMBER_STATES = new Set([
  'AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR', 'DE', 'GR', 'HU', 'IE',
  'IT', 'LV', 'LT', 'LU', 'MT', 'NL', 'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE',
]);

// All 18 statutory NIS2 sectors: Annex I (11 High Criticality) + Annex II (7 Other Critical)
const NIS2_SECTORS = {
  // --- ANNEX I: SECTORS OF HIGH CRITICALITY (11) ---
  ENERGY: {
    code: 'ENERGY',
    annex: 'ANNEX_I',
    name: 'Energy (Electricity, District Heating, Oil, Gas, Hydrogen)',
    subsectors: ['ELECTRICITY', 'DISTRICT_HEATING', 'OIL', 'GAS', 'HYDROGEN'],
    doraLexSpecialis: false,
    art26OneStopShop: false,
  },
  TRANSPORT: {
    code: 'TRANSPORT',
    annex: 'ANNEX_I',
    name: 'Transport (Air, Rail, Water, Road)',
    subsectors: ['AIR', 'RAIL', 'WATER', 'ROAD'],
    doraLexSpecialis: false,
    art26OneStopShop: false,
  },
  BANKING: {
    code: 'BANKING',
    annex: 'ANNEX_I',
    name: 'Banking (Credit Institutions — Art. 4 DORA Lex Specialis)',
    subsectors: ['CREDIT_INSTITUTION'],
    doraLexSpecialis: true,
    art26OneStopShop: false,
  },
  FINANCIAL_MARKET_INFRA: {
    code: 'FINANCIAL_MARKET_INFRA',
    annex: 'ANNEX_I',
    name: 'Financial Market Infrastructures (Trading Venues, CCPs — Art. 4 DORA)',
    subsectors: ['TRADING_VENUE', 'CENTRAL_COUNTERPARTY'],
    doraLexSpecialis: true,
    art26OneStopShop: false,
  },
  HEALTH: {
    code: 'HEALTH',
    annex: 'ANNEX_I',
    name: 'Health (Healthcare Providers, EU Ref Labs, Pharma R&D/Mfg, Critical MedTech)',
    subsectors: ['HEALTHCARE_PROVIDER', 'EU_REFERENCE_LAB', 'PHARMA_RD_MFG', 'CRITICAL_MEDICAL_DEVICE'],
    doraLexSpecialis: false,
    art26OneStopShop: false,
  },
  DRINKING_WATER: {
    code: 'DRINKING_WATER',
    annex: 'ANNEX_I',
    name: 'Drinking Water Suppliers & Distributors',
    subsectors: ['WATER_UTILITY'],
    doraLexSpecialis: false,
    art26OneStopShop: false,
  },
  WASTE_WATER: {
    code: 'WASTE_WATER',
    annex: 'ANNEX_I',
    name: 'Waste Water Collection, Disposal & Treatment',
    subsectors: ['WASTE_WATER_OPERATOR'],
    doraLexSpecialis: false,
    art26OneStopShop: false,
  },
  DIGITAL_INFRASTRUCTURE: {
    code: 'DIGITAL_INFRASTRUCTURE',
    annex: 'ANNEX_I',
    name: 'Digital Infrastructure (IXP, DNS, TLD, Cloud, Data Centre, CDN, TSP, Public Telecom)',
    subsectors: [
      'IXP',
      'DNS_SERVICE_PROVIDER',
      'TLD_NAME_REGISTRY',
      'CLOUD_COMPUTING',
      'DATA_CENTRE',
      'CDN',
      'QUALIFIED_TRUST_SERVICE_PROVIDER',
      'NON_QUALIFIED_TSP',
      'PUBLIC_ELECTRONIC_COMMS',
    ],
    doraLexSpecialis: false,
    art26OneStopShop: true,
  },
  ICT_SERVICE_MANAGEMENT: {
    code: 'ICT_SERVICE_MANAGEMENT',
    annex: 'ANNEX_I',
    name: 'ICT Service Management B2B (Managed Service Providers & MSSPs)',
    subsectors: ['MSP', 'MSSP'],
    doraLexSpecialis: false,
    art26OneStopShop: true,
  },
  PUBLIC_ADMINISTRATION: {
    code: 'PUBLIC_ADMINISTRATION',
    annex: 'ANNEX_I',
    name: 'Public Administration (Central & Regional Governments)',
    subsectors: ['CENTRAL_PUBLIC_ADMINISTRATION', 'REGIONAL_PUBLIC_ADMINISTRATION'],
    doraLexSpecialis: false,
    art26OneStopShop: false,
  },
  SPACE: {
    code: 'SPACE',
    annex: 'ANNEX_I',
    name: 'Space (Ground-Based Space Infrastructure Operators)',
    subsectors: ['SPACE_GROUND_INFRA'],
    doraLexSpecialis: false,
    art26OneStopShop: false,
  },

  // --- ANNEX II: OTHER CRITICAL SECTORS (7) ---
  POSTAL_COURIER: {
    code: 'POSTAL_COURIER',
    annex: 'ANNEX_II',
    name: 'Postal and Courier Services',
    subsectors: ['POSTAL_PROVIDER', 'COURIER_SERVICE'],
    doraLexSpecialis: false,
    art26OneStopShop: false,
  },
  WASTE_MANAGEMENT: {
    code: 'WASTE_MANAGEMENT',
    annex: 'ANNEX_II',
    name: 'Waste Management Undertakings',
    subsectors: ['WASTE_OPERATOR'],
    doraLexSpecialis: false,
    art26OneStopShop: false,
  },
  CHEMICALS: {
    code: 'CHEMICALS',
    annex: 'ANNEX_II',
    name: 'Manufacture, Production & Distribution of Chemicals',
    subsectors: ['CHEMICAL_MANUFACTURER', 'CHEMICAL_DISTRIBUTOR'],
    doraLexSpecialis: false,
    art26OneStopShop: false,
  },
  FOOD: {
    code: 'FOOD',
    annex: 'ANNEX_II',
    name: 'Production, Processing & Distribution of Food (Wholesale / Industrial)',
    subsectors: ['FOOD_PROCESSOR', 'FOOD_WHOLESALER'],
    doraLexSpecialis: false,
    art26OneStopShop: false,
  },
  MANUFACTURING: {
    code: 'MANUFACTURING',
    annex: 'ANNEX_II',
    name: 'Manufacturing (Medical Devices, Computer/Electronic/Optical, Electrical, Machinery, Automotive, Transport)',
    subsectors: [
      'MEDICAL_DEVICES',
      'ELECTRONICS_OPTICAL',
      'ELECTRICAL_EQUIPMENT',
      'MACHINERY_EQUIPMENT',
      'MOTOR_VEHICLES',
      'OTHER_TRANSPORT_EQUIPMENT',
    ],
    doraLexSpecialis: false,
    art26OneStopShop: false,
  },
  DIGITAL_PROVIDERS: {
    code: 'DIGITAL_PROVIDERS',
    annex: 'ANNEX_II',
    name: 'Digital Providers (Online Marketplaces, Search Engines, Social Networking Platforms)',
    subsectors: ['ONLINE_MARKETPLACE', 'ONLINE_SEARCH_ENGINE', 'SOCIAL_NETWORK_PLATFORM'],
    doraLexSpecialis: false,
    art26OneStopShop: true,
  },
  RESEARCH: {
    code: 'RESEARCH',
    annex: 'ANNEX_II',
    name: 'Research Organisations',
    subsectors: ['RESEARCH_ORG'],
    doraLexSpecialis: false,
    art26OneStopShop: false,
  },
};

const SIZE_INDEPENDENT_ESSENTIAL_SUBSECTORS = new Set([
  'QUALIFIED_TRUST_SERVICE_PROVIDER',
  'TLD_NAME_REGISTRY',
  'DNS_SERVICE_PROVIDER',
  'CENTRAL_PUBLIC_ADMINISTRATION',
]);

// All 10 statutory Art. 21(2)(a)-(j) cybersecurity risk-management measures
const ART21_MEASURES = [
  { id: 'ART21_2_A', article: 'Art. 21(2)(a)', title: 'Policies on risk analysis and information system security', ir2024_2690: 'Annex §1-2' },
  { id: 'ART21_2_B', article: 'Art. 21(2)(b)', title: 'Incident handling (prevention, detection, response & CSIRT reporting)', ir2024_2690: 'Annex §3' },
  { id: 'ART21_2_C', article: 'Art. 21(2)(c)', title: 'Business continuity (backup management, disaster recovery & crisis management)', ir2024_2690: 'Annex §4' },
  { id: 'ART21_2_D', article: 'Art. 21(2)(d)', title: 'Supply chain security (direct suppliers & service providers)', ir2024_2690: 'Annex §5' },
  { id: 'ART21_2_E', article: 'Art. 21(2)(e)', title: 'Security in network & IS acquisition, development & maintenance (incl. CVD)', ir2024_2690: 'Annex §6' },
  { id: 'ART21_2_F', article: 'Art. 21(2)(f)', title: 'Policies & procedures to assess effectiveness of risk-management measures', ir2024_2690: 'Annex §7' },
  { id: 'ART21_2_G', article: 'Art. 21(2)(g)', title: 'Basic cyber hygiene practices and cybersecurity training', ir2024_2690: 'Annex §8' },
  { id: 'ART21_2_H', article: 'Art. 21(2)(h)', title: 'Policies and procedures regarding the use of cryptography and encryption', ir2024_2690: 'Annex §9' },
  { id: 'ART21_2_I', article: 'Art. 21(2)(i)', title: 'Human resources security, access control policies and asset management', ir2024_2690: 'Annex §10-12' },
  { id: 'ART21_2_J', article: 'Art. 21(2)(j)', title: 'Multi-factor / continuous authentication & secured emergency communications', ir2024_2690: 'Annex §11.7' },
];

const NON_WAIVABLE_PROHIBITIONS = new Set([
  'ART23_24H_CSIRT_EARLY_WARNING',
  'ART20_BOARD_TRAINING_AND_LIABILITY',
  'ART21_MFA_AND_ENCRYPTION_CORE',
  'ART27_NATIONAL_REGISTRY_FILING',
]);

const ALLOWED_WAIVER_TYPES = new Set([
  'LEGACY_OT_SEGMENTATION_COMPENSATING',
  'SUPPLIER_ANNUAL_AUDIT_GRACE',
  'DR_FAILOVER_DRILL_EXTENSION',
  'CRYPTO_MIGRATION_BRIDGE',
]);

const NATIONAL_CSIRT_DIRECTORY = {
  DE: { authority: 'BSI (Bundesamt für Sicherheit in der Informationstechnik)', csirt: 'CERT-Bund', portal: 'meldestelle.bsi.bund.de' },
  FR: { authority: 'ANSSI', csirt: 'CERT-FR', portal: 'monservice.cyber.gouv.fr' },
  NL: { authority: 'RDI / NCSC-NL', csirt: 'NCSC-NL', portal: 'ncsc.nl' },
  IE: { authority: 'NCSC Ireland', csirt: 'CSIRT-IE', portal: 'ncsc.gov.ie' },
  ES: { authority: 'CCN / INCIBE', csirt: 'CCN-CERT / INCIBE-CERT', portal: 'incibe-cert.es' },
  IT: { authority: 'ACN (Agenzia per la Cybersicurezza Nazionale)', csirt: 'CSIRT Italia', portal: 'csirt.gov.it' },
  BE: { authority: 'CCB (Centre for Cybersecurity Belgium)', csirt: 'CERT.be', portal: 'safeonweb.be' },
  SE: { authority: 'MSB', csirt: 'CERT-SE', portal: 'cert.se' },
  PL: { authority: 'NASK / CSIRT NASK', csirt: 'CSIRT NASK', portal: 'incydent.cert.pl' },
  AT: { authority: 'BMI / NIS-Behörde', csirt: 'CERT.at', portal: 'cert.at' },
};

function getMemberStateCsirt(ms) {
  const code = String(ms || '').trim().toUpperCase();
  return NATIONAL_CSIRT_DIRECTORY[code] || {
    authority: `National Competent Authority (${code})`,
    csirt: `CSIRT-${code}`,
    portal: `csirt.${code.toLowerCase()}.europa.eu`,
  };
}

function validateMemberState(code) {
  const ms = String(code || '').trim().toUpperCase();
  if (!EU27_MEMBER_STATES.has(ms)) {
    return { valid: false, memberState: ms, error: `Member state "${ms}" is not an EU-27 member state` };
  }
  return { valid: true, memberState: ms };
}

// Official ISO 17442 / ISO 7064 Mod-97-10 LEI Validator
function leiToNumericString(str) {
  let out = '';
  for (const ch of str) {
    const code = ch.charCodeAt(0);
    if (code >= 48 && code <= 57) out += ch;
    else if (code >= 65 && code <= 90) out += String(code - 55);
    else return null;
  }
  return out;
}

function validateLei(rawLei) {
  const lei = String(rawLei || '').trim().toUpperCase();
  if (!/^[A-Z0-9]{18}[0-9]{2}$/.test(lei)) {
    return { valid: false, lei, error: 'LEI must be 20 alphanumeric characters ending in 2 check digits (ISO 17442)' };
  }
  const numeric = leiToNumericString(lei);
  if (!numeric) return { valid: false, lei, error: 'Invalid characters in LEI' };
  const rem = BigInt(numeric) % 97n;
  if (rem !== 1n) {
    return { valid: false, lei, error: `ISO 7064 Mod-97-10 checksum failed (remainder=${rem.toString()}, expected 1)` };
  }
  return { valid: true, lei };
}

function makeValidLei(prefix18) {
  const base = String(prefix18 || '').trim().toUpperCase();
  if (!/^[A-Z0-9]{18}$/.test(base)) {
    throw new Error('prefix18 must be 18 uppercase alphanumeric characters');
  }
  const numeric = leiToNumericString(`${base}00`);
  const rem = Number(BigInt(numeric) % 97n);
  const check = String(98 - rem).padStart(2, '0');
  return `${base}${check}`;
}

// Art. 2 & Art. 3 Size-Cap + Essential/Important Classification Engine (exact BigInt EUR cents)
const LARGE_TURNOVER_CENTS = 5_000_000_000n; // EUR 50,000,000.00
const LARGE_BALANCE_CENTS = 4_300_000_000n;  // EUR 43,000,000.00
const MEDIUM_TURNOVER_CENTS = 1_000_000_000n; // EUR 10,000,000.00
const MEDIUM_BALANCE_CENTS = 1_000_000_000n;  // EUR 10,000,000.00

function toBigIntCents(val) {
  if (typeof val === 'bigint') return val >= 0n ? val : 0n;
  if (typeof val === 'string' && /^\d+$/.test(val.trim())) return BigInt(val.trim());
  const num = Number(val);
  if (!Number.isFinite(num) || num < 0) return 0n;
  return BigInt(Math.round(num));
}

function classifyEntitySize(employees, annualTurnoverEurCents, balanceSheetEurCents) {
  const emp = Math.max(0, Math.floor(Number(employees) || 0));
  const turn = toBigIntCents(annualTurnoverEurCents);
  const bal = toBigIntCents(balanceSheetEurCents);

  if (emp >= 250 || (turn > LARGE_TURNOVER_CENTS && bal > LARGE_BALANCE_CENTS)) {
    return 'LARGE';
  }
  if (emp >= 50 || (turn > MEDIUM_TURNOVER_CENTS && bal > MEDIUM_BALANCE_CENTS)) {
    return 'MEDIUM';
  }
  return 'SMALL_MICRO';
}

function classifyNis2Entity(input = {}) {
  const sectorCode = String(input.sector || '').trim().toUpperCase();
  const sectorInfo = NIS2_SECTORS[sectorCode];
  if (!sectorInfo) {
    return {
      valid: false,
      error: `Unknown NIS2 sector "${sectorCode}"`,
    };
  }
  const subsector = String(input.subsector || sectorInfo.subsectors[0] || '').trim().toUpperCase();
  const employees = Math.max(0, Math.floor(Number(input.employees) || 0));
  const annualTurnoverEurCents = toBigIntCents(input.annualTurnoverEurCents);
  const balanceSheetEurCents = toBigIntCents(input.balanceSheetEurCents);
  const sizeTier = classifyEntitySize(employees, annualTurnoverEurCents, balanceSheetEurCents);

  const isSoleProvider = Boolean(input.isSoleProvider);
  const isCriticalCer = Boolean(input.isCriticalCer);
  const isSystemicDisruption = Boolean(input.isSystemicDisruption);
  const isNonQualifiedTsp = subsector === 'NON_QUALIFIED_TSP';
  const isPublicTelecom = subsector === 'PUBLIC_ELECTRONIC_COMMS';

  let classification = 'OUT_OF_SCOPE';
  let legalBasis = 'Below Art. 2(1) medium-enterprise size cap (employees < 50 and turnover/balance sheet <= EUR 10M)';
  let supervisionRegime = 'NONE';
  const rationale = [];

  if (SIZE_INDEPENDENT_ESSENTIAL_SUBSECTORS.has(subsector)) {
    classification = 'ESSENTIAL';
    legalBasis = `Art. 2(2)(a) & Art. 3(1)(a)/(c): Size-independent Essential Entity (${subsector})`;
    rationale.push(`Subsector ${subsector} is Essential regardless of enterprise size.`);
  } else if (isCriticalCer) {
    classification = 'ESSENTIAL';
    legalBasis = 'Art. 3(1)(f): Identified as a Critical Entity under CER Directive (EU) 2022/2557';
    rationale.push('Critical Entity under CER Directive is automatically Essential.');
  } else if (isSoleProvider || isSystemicDisruption) {
    classification = 'ESSENTIAL';
    legalBasis = 'Art. 2(2)(b)-(d) & Art. 3(1)(e): Sole provider in Member State / systemic disruption criticality';
    rationale.push('Member State sole-provider or systemic disruption override applies.');
  } else if (isPublicTelecom) {
    if (sizeTier === 'LARGE' || sizeTier === 'MEDIUM') {
      classification = 'ESSENTIAL';
      legalBasis = 'Art. 3(1)(b): Public electronic communications provider at/above medium size cap';
    } else {
      classification = 'IMPORTANT';
      legalBasis = 'Art. 2(2)(a)(ii) & Art. 3(2): Small/micro public electronic communications provider';
    }
    rationale.push(`Public telecom provider (${sizeTier}) classified as ${classification}.`);
  } else if (isNonQualifiedTsp) {
    classification = sizeTier === 'LARGE' ? 'ESSENTIAL' : 'IMPORTANT';
    legalBasis = 'Art. 2(2)(a)(i): Non-qualified Trust Service Provider falls in scope regardless of size';
    rationale.push('Non-qualified TSP is in scope regardless of size.');
  } else if (sectorInfo.annex === 'ANNEX_I') {
    if (sizeTier === 'LARGE') {
      classification = 'ESSENTIAL';
      legalBasis = `Art. 3(1)(a): Annex I High-Criticality Sector (${sectorCode}) exceeding medium enterprise cap (LARGE)`;
    } else if (sizeTier === 'MEDIUM') {
      classification = 'IMPORTANT';
      legalBasis = `Art. 3(2): Annex I High-Criticality Sector (${sectorCode}) at MEDIUM enterprise size`;
    } else {
      classification = 'OUT_OF_SCOPE';
    }
  } else if (sectorInfo.annex === 'ANNEX_II') {
    if (sizeTier === 'LARGE' || sizeTier === 'MEDIUM') {
      classification = 'IMPORTANT';
      legalBasis = `Art. 3(2): Annex II Other Critical Sector (${sectorCode}) at ${sizeTier} size`;
    } else {
      classification = 'OUT_OF_SCOPE';
    }
  }

  if (classification === 'ESSENTIAL') {
    supervisionRegime = 'EX_ANTE_AND_EX_POST_ART32';
  } else if (classification === 'IMPORTANT') {
    supervisionRegime = 'EX_POST_ART33';
  }

  const doraLexSpecialis = Boolean(sectorInfo.doraLexSpecialis);
  if (doraLexSpecialis && classification !== 'OUT_OF_SCOPE') {
    rationale.push('Art. 4 Lex Specialis: EU DORA (EU 2022/2554) supersedes NIS2 Art. 21/23 supervision for financial entities.');
  }

  const implementingReg2024_2690Applies =
    classification !== 'OUT_OF_SCOPE' &&
    (sectorCode === 'DIGITAL_INFRASTRUCTURE' ||
      sectorCode === 'ICT_SERVICE_MANAGEMENT' ||
      sectorCode === 'DIGITAL_PROVIDERS');

  const art26OneStopShop = Boolean(sectorInfo.art26OneStopShop) && classification !== 'OUT_OF_SCOPE';
  const fineExposure = calculateArt34FineExposure(classification, annualTurnoverEurCents);

  return {
    valid: true,
    sector: sectorCode,
    sectorName: sectorInfo.name,
    annex: sectorInfo.annex,
    subsector,
    sizeTier,
    employees,
    annualTurnoverEurCents: annualTurnoverEurCents.toString(),
    balanceSheetEurCents: balanceSheetEurCents.toString(),
    classification,
    inScope: classification !== 'OUT_OF_SCOPE',
    supervisionRegime,
    legalBasis,
    doraLexSpecialis,
    implementingReg2024_2690Applies,
    art26OneStopShop,
    tspFastNotification24h: subsector === 'QUALIFIED_TRUST_SERVICE_PROVIDER' || subsector === 'NON_QUALIFIED_TSP',
    fineExposure,
    rationale,
  };
}

// Art. 34 Exact BigInt Administrative Fine Exposure Calculator
// Essential (Art. 34(4)): max(EUR 10,000,000, 2.0% global annual turnover)
// Important (Art. 34(5)): max(EUR 7,000,000, 1.4% global annual turnover)
function calculateArt34FineExposure(classification, annualTurnoverEurCents) {
  const turnover = toBigIntCents(annualTurnoverEurCents);
  const cls = String(classification || 'OUT_OF_SCOPE').toUpperCase();

  if (cls === 'ESSENTIAL') {
    const fixedFloor = 1_000_000_000n; // EUR 10,000,000.00 in cents
    const pctBps = 200n; // 2.00%
    const pctCap = (turnover * pctBps) / 10_000n;
    const maxFineCents = pctCap > fixedFloor ? pctCap : fixedFloor;
    return {
      article: 'Art. 34(4)',
      classification: 'ESSENTIAL',
      fixedFloorEurCents: fixedFloor.toString(),
      turnoverPercentBps: 200,
      turnoverCapEurCents: pctCap.toString(),
      maxFineEurCents: maxFineCents.toString(),
      bindingDriver: pctCap > fixedFloor ? 'TURNOVER_2_0_PCT' : 'FIXED_10M_EUR',
    };
  }
  if (cls === 'IMPORTANT') {
    const fixedFloor = 700_000_000n; // EUR 7,000,000.00 in cents
    const pctBps = 140n; // 1.40%
    const pctCap = (turnover * pctBps) / 10_000n;
    const maxFineCents = pctCap > fixedFloor ? pctCap : fixedFloor;
    return {
      article: 'Art. 34(5)',
      classification: 'IMPORTANT',
      fixedFloorEurCents: fixedFloor.toString(),
      turnoverPercentBps: 140,
      turnoverCapEurCents: pctCap.toString(),
      maxFineEurCents: maxFineCents.toString(),
      bindingDriver: pctCap > fixedFloor ? 'TURNOVER_1_4_PCT' : 'FIXED_7M_EUR',
    };
  }
  return {
    article: 'N/A',
    classification: 'OUT_OF_SCOPE',
    fixedFloorEurCents: '0',
    turnoverPercentBps: 0,
    turnoverCapEurCents: '0',
    maxFineEurCents: '0',
    bindingDriver: 'OUT_OF_SCOPE',
  };
}

// Art. 20 Board Training & Management Body Attestation Expiry Engine (365-day annual cadence)
function evaluateBoardGovernance(boardMembers, boardResolution, nowIso = new Date().toISOString()) {
  const nowMs = Date.parse(nowIso);
  const members = Array.isArray(boardMembers) ? boardMembers : [];
  let compliantCount = 0;
  let expiringSoonCount = 0;
  let expiredCount = 0;

  const evaluatedMembers = members.map((m) => {
    const completedMs = m.lastTrainingCompletedAt ? Date.parse(m.lastTrainingCompletedAt) : NaN;
    const cadenceDays = Number(m.trainingCadenceDays || 365);
    const expiresMs = Number.isFinite(completedMs) ? completedMs + cadenceDays * 86400 * 1000 : NaN;
    const daysRemaining = Number.isFinite(expiresMs) ? Math.floor((expiresMs - nowMs) / (86400 * 1000)) : -999;

    let trainingStatus = 'EXPIRED';
    if (!Number.isFinite(expiresMs) || daysRemaining < 0) {
      trainingStatus = 'EXPIRED';
      expiredCount += 1;
    } else if (daysRemaining <= 30) {
      trainingStatus = 'EXPIRING_SOON';
      expiringSoonCount += 1;
      compliantCount += 1;
    } else {
      trainingStatus = 'CURRENT';
      compliantCount += 1;
    }

    return {
      ...m,
      trainingExpiresAt: Number.isFinite(expiresMs) ? new Date(expiresMs).toISOString() : null,
      daysRemaining,
      trainingStatus,
    };
  });

  const resolutionApproved = Boolean(boardResolution && boardResolution.status === 'CERTIFIED');
  const allTrained = members.length > 0 && expiredCount === 0;
  const compliant = resolutionApproved && allTrained;

  return {
    totalDirectors: members.length,
    compliantCount,
    expiringSoonCount,
    expiredCount,
    resolutionApproved,
    allTrained,
    compliant,
    evaluatedMembers,
  };
}

// Art. 23(3) & Implementing Reg (EU) 2024/2690 Significant Incident Classifier
const FINANCIAL_LOSS_THRESHOLD_CENTS = 50_000_000n; // EUR 500,000.00 (IR 2024/2690 Art. 3(1)(a))

function classifyIncidentSignificance(input = {}, entityTurnoverEurCents = 0n) {
  const financialLossCents = toBigIntCents(input.financialLossEurCents);
  const turnover = toBigIntCents(entityTurnoverEurCents);
  const fivePctTurnover = turnover > 0n ? (turnover * 500n) / 10_000n : 0n;
  const effectiveFinancialCap =
    fivePctTurnover > 0n && fivePctTurnover < FINANCIAL_LOSS_THRESHOLD_CENTS
      ? fivePctTurnover
      : FINANCIAL_LOSS_THRESHOLD_CENTS;

  const serviceDowntimeMinutes = Math.max(0, Number(input.serviceDowntimeMinutes) || 0);
  const affectedUsers = Math.max(0, Number(input.affectedUsers) || 0);
  const unauthorizedExfiltration = Boolean(input.unauthorizedExfiltration);
  const maliciousSuspected = Boolean(input.maliciousSuspected);
  const crossBorderImpact = Boolean(input.crossBorderImpact);
  const lifeOrSafetyImpact = Boolean(input.lifeOrSafetyImpact);
  const tradeSecretsCompromised = Boolean(input.tradeSecretsCompromised);

  const triggeredCriteria = [];
  if (financialLossCents >= effectiveFinancialCap && financialLossCents > 0n) {
    triggeredCriteria.push('IR_2024_2690_FINANCIAL_LOSS_THRESHOLD');
  }
  if (serviceDowntimeMinutes >= 60) {
    triggeredCriteria.push('SERVICE_AVAILABILITY_DISRUPTION_GE_60M');
  }
  if (affectedUsers >= 1000) {
    triggeredCriteria.push('AFFECTED_RECIPIENTS_GE_1000');
  }
  if (unauthorizedExfiltration) {
    triggeredCriteria.push('UNAUTHORIZED_DATA_EXFILTRATION');
  }
  if (tradeSecretsCompromised) {
    triggeredCriteria.push('TRADE_SECRETS_EXFILTRATION');
  }
  if (lifeOrSafetyImpact) {
    triggeredCriteria.push('DEATH_OR_HEALTH_DAMAGE_IMPACT');
  }
  if (crossBorderImpact && maliciousSuspected) {
    triggeredCriteria.push('CROSS_BORDER_MALICIOUS_INCIDENT');
  }

  return {
    significant: triggeredCriteria.length > 0,
    triggeredCriteria,
    financialLossEurCents: financialLossCents.toString(),
    effectiveFinancialThresholdEurCents: effectiveFinancialCap.toString(),
    serviceDowntimeMinutes,
    affectedUsers,
    maliciousSuspected,
    crossBorderImpact,
    recipientAdvisoryRequired: Boolean(
      triggeredCriteria.length > 0 && (affectedUsers > 0 || unauthorizedExfiltration || serviceDowntimeMinutes >= 60)
    ),
  };
}

// Art. 23(4) Sequential CSIRT Statutory Clock Evaluator (24h Early Warning, 72h Notification [24h for TSP], 30d Final Report)
function evaluateCsirtSla(incident, nowIso = new Date().toISOString()) {
  const nowMs = Date.parse(nowIso);
  const awareMs = Date.parse(incident.awareAt || incident.createdAt || nowIso);
  const isTsp = Boolean(incident.tspFastNotification24h);

  const earlyWarningDueMs = awareMs + 24 * 3600 * 1000;
  const notificationHours = isTsp ? 24 : 72;
  const notificationDueMs = awareMs + notificationHours * 3600 * 1000;
  const notificationRefMs = incident.incidentNotificationAt
    ? Date.parse(incident.incidentNotificationAt)
    : notificationDueMs;
  const finalReportDueMs = notificationRefMs + 30 * 86400 * 1000;

  const earlySubmitted = Boolean(incident.earlyWarningAt);
  const notifSubmitted = Boolean(incident.incidentNotificationAt);
  const finalSubmitted = Boolean(incident.finalReportAt || incident.progressReportAt);

  const earlyOverdue = !earlySubmitted && nowMs > earlyWarningDueMs;
  const notifOverdue = !notifSubmitted && nowMs > notificationDueMs;
  const finalOverdue = !finalSubmitted && nowMs > finalReportDueMs;

  const earlyBreachedOnSubmit = earlySubmitted && Date.parse(incident.earlyWarningAt) > earlyWarningDueMs;
  const notifBreachedOnSubmit = notifSubmitted && Date.parse(incident.incidentNotificationAt) > notificationDueMs;
  const finalBreachedOnSubmit = finalSubmitted && Date.parse(incident.finalReportAt || incident.progressReportAt) > finalReportDueMs;

  const slaBreached =
    earlyOverdue || notifOverdue || finalOverdue || earlyBreachedOnSubmit || notifBreachedOnSubmit || finalBreachedOnSubmit;

  let nextRequiredStage = 'CLOSED';
  if (!earlySubmitted) nextRequiredStage = 'EARLY_WARNING_24H';
  else if (!notifSubmitted) nextRequiredStage = isTsp ? 'INCIDENT_NOTIFICATION_24H_TSP' : 'INCIDENT_NOTIFICATION_72H';
  else if (!finalSubmitted) nextRequiredStage = 'FINAL_OR_PROGRESS_REPORT_30D';
  else if (incident.status !== 'CERTIFIED_CLOSED') nextRequiredStage = 'DUAL_CONTROL_CLOSURE';

  return {
    awareAt: new Date(awareMs).toISOString(),
    tspFastNotification24h: isTsp,
    earlyWarningDueAt: new Date(earlyWarningDueMs).toISOString(),
    incidentNotificationDueAt: new Date(notificationDueMs).toISOString(),
    finalReportDueAt: new Date(finalReportDueMs).toISOString(),
    earlyWarningSubmitted: earlySubmitted,
    incidentNotificationSubmitted: notifSubmitted,
    finalReportSubmitted: finalSubmitted,
    earlyOverdue,
    notifOverdue,
    finalOverdue,
    slaBreached,
    nextRequiredStage,
    hoursToEarlyWarningDeadline: Math.round(((earlyWarningDueMs - nowMs) / 3600000) * 10) / 10,
    hoursToNotificationDeadline: Math.round(((notificationDueMs - nowMs) / 3600000) * 10) / 10,
    daysToFinalReportDeadline: Math.round(((finalReportDueMs - nowMs) / 86400000) * 10) / 10,
  };
}

// Art. 21(2)(d) Supply-Chain & Direct ICT Supplier Risk Scorer
function scoreSupplierRisk(supplier) {
  const criticality = String(supplier.criticality || 'STANDARD').toUpperCase();
  let score = criticality === 'CRITICAL' ? 45 : criticality === 'HIGH' ? 30 : 15;
  const blockers = [];

  if (!supplier.hasSecuritySlaClause) {
    score += 20;
    if (criticality === 'CRITICAL') blockers.push('CRITICAL_SUPPLIER_MISSING_ART21_SLA');
  }
  if (!supplier.hasIncidentNotify24hClause) {
    score += 15;
    if (criticality === 'CRITICAL') blockers.push('CRITICAL_SUPPLIER_MISSING_24H_NOTIFY_CLAUSE');
  }
  if (supplier.art22CoordinatedRiskFlag) {
    score += 25;
    blockers.push('ART22_EU_COORDINATED_RISK_EXPOSURE');
  }
  if (!supplier.iso27001OrSoc2Verified) {
    score += 10;
  }
  if (supplier.reviewStatus !== 'VERIFIED') {
    score += 15;
    if (criticality === 'CRITICAL') blockers.push('CRITICAL_SUPPLIER_REVIEW_PENDING');
  }

  const riskScore = Math.min(100, score);
  const riskTier = riskScore >= 70 ? 'CRITICAL' : riskScore >= 45 ? 'HIGH' : riskScore >= 25 ? 'MEDIUM' : 'LOW';
  return {
    riskScore,
    riskTier,
    blockers,
  };
}

// Strictly Balanced Double-Entry Cyber Remediation & Compliance Reserve GL Journal Entries (Debits === Credits)
function buildBalancedReserveJournalEntry(entityId, memberState, referenceId, amountEurCents, description) {
  const amt = toBigIntCents(amountEurCents);
  const amtStr = amt.toString();
  const lines = [
    {
      accountCode: '6410',
      accountName: 'NIS2 Cyber Resilience & Incident Remediation Expense',
      debitEurCents: amtStr,
      creditEurCents: '0',
    },
    {
      accountCode: '2350',
      accountName: 'Accrued NIS2 Statutory Remediation Reserve',
      debitEurCents: '0',
      creditEurCents: amtStr,
    },
  ];
  const totalDebit = lines.reduce((acc, l) => acc + BigInt(l.debitEurCents), 0n);
  const totalCredit = lines.reduce((acc, l) => acc + BigInt(l.creditEurCents), 0n);
  return {
    entityId,
    memberState,
    referenceId,
    description,
    currency: 'EUR',
    totalDebitEurCents: totalDebit.toString(),
    totalCreditEurCents: totalCredit.toString(),
    balanced: totalDebit === totalCredit,
    lines,
    postedAt: new Date().toISOString(),
  };
}

module.exports = {
  EU27_MEMBER_STATES,
  NIS2_SECTORS,
  ART21_MEASURES,
  NON_WAIVABLE_PROHIBITIONS,
  ALLOWED_WAIVER_TYPES,
  getMemberStateCsirt,
  validateMemberState,
  validateLei,
  makeValidLei,
  toBigIntCents,
  classifyEntitySize,
  classifyNis2Entity,
  calculateArt34FineExposure,
  evaluateBoardGovernance,
  classifyIncidentSignificance,
  evaluateCsirtSla,
  scoreSupplierRisk,
  buildBalancedReserveJournalEntry,
};
