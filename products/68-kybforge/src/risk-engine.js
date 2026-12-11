'use strict';

// FATF Call for Action (Black List) + Comprehensive Sanctions Embargo Jurisdictions
const PROHIBITED_COUNTRIES = new Set(['KP', 'IR', 'MM', 'SY', 'CU']);

// FATF Grey List + High-Risk Offshore Secrecy Jurisdictions
const HIGH_RISK_COUNTRIES = new Set([
  'KY', 'VG', 'PA', 'SC', 'VU', 'YE', 'SS', 'HT', 'BF', 'ML',
  'CD', 'TZ', 'VE', 'RU', 'BY', 'AF', 'SO', 'LY', 'SD',
]);

// Elevated Cross-Border Monitoring Corridors
const ELEVATED_COUNTRIES = new Set(['VN', 'TH', 'PH', 'ID', 'AE', 'HK', 'TR', 'NG', 'ZA', 'MX', 'BR']);

// Prohibited Industry / MCC Categories (Statutory Hard Block)
const PROHIBITED_MCCS = new Set(['SHELL_BANK', 'UNLICENSED_MSB', '7995_UNLICENSED', 'DARKNET_MARKET', 'ILLEGAL_ARMS']);

// High-Risk Industry / MCC Categories (Mandatory EDD Consideration)
const HIGH_RISK_MCCS = new Set(['6051', '6012', '7995', '5094', '5999_CBD', '5999_DEF', '6211', '4829']);

// Medium-Risk Industry / MCC Categories
const MEDIUM_RISK_MCCS = new Set(['5999', '4722', '6513', '5969', '5816', '7399']);

const PERIODIC_REVIEW_MONTHS = {
  LOW: 36,
  MEDIUM: 24,
  HIGH: 12,
  PROHIBITED: 0,
};

function daysSinceIso(isoDate) {
  if (!isoDate) return null;
  const ts = Date.parse(isoDate);
  if (!Number.isFinite(ts)) return null;
  return Math.max(0, Math.floor((Date.now() - ts) / 86400000));
}

function getRequiredDocumentsForTier(riskTier, mcc) {
  const base = [
    { docType: 'articles_of_incorporation', label: 'Articles / Certificate of Incorporation', mandatory: true },
    { docType: 'tax_id_letter', label: 'Official Tax ID / EIN / VAT / MST Registration Letter', mandatory: true },
    { docType: 'beneficial_ownership_declaration', label: 'Signed Beneficial Ownership & Control Prong Declaration', mandatory: true },
    { docType: 'ubo_government_id', label: 'Government Photo ID for All UBOs & Control Persons', mandatory: true },
  ];

  if (riskTier === 'HIGH' || riskTier === 'PROHIBITED') {
    base.push({
      docType: 'source_of_funds_statement',
      label: 'EDD Source of Funds / Bank Reference Statement',
      mandatory: true,
    });
  }

  if (HIGH_RISK_MCCS.has(String(mcc || '').toUpperCase())) {
    base.push({
      docType: 'aml_compliance_program',
      label: 'AML/BSA Program Policy & Regulatory License Copy',
      mandatory: true,
    });
  }

  return base;
}

/**
 * Deterministic FATF / FinCEN BSA AML Risk Scoring Matrix (0-100).
 * Separates statutory non-waivable blockers from waivable operational/EDD risk factors.
 */
function calculateAmlRisk(app, registryReport, uboReport) {
  let score = 0;
  const factors = [];
  const statutoryBlockers = [];

  const incCountry = String(app.incorporationCountry || 'US').toUpperCase();
  const opCountry = String(app.operatingCountry || incCountry).toUpperCase();
  const mcc = String(app.mcc || '5734').toUpperCase();

  // 1. Jurisdiction Risk
  if (PROHIBITED_COUNTRIES.has(incCountry) || PROHIBITED_COUNTRIES.has(opCountry)) {
    score += 100;
    const hit = PROHIBITED_COUNTRIES.has(incCountry) ? incCountry : opCountry;
    factors.push({ code: 'PROHIBITED_JURISDICTION', weight: 100, detail: `Jurisdiction ${hit} is on FATF Black List / Comprehensive Embargo.` });
    statutoryBlockers.push(`PROHIBITED_JURISDICTION:${hit}`);
  } else if (HIGH_RISK_COUNTRIES.has(incCountry) || HIGH_RISK_COUNTRIES.has(opCountry)) {
    const hit = HIGH_RISK_COUNTRIES.has(incCountry) ? incCountry : opCountry;
    score += 30;
    factors.push({ code: 'HIGH_RISK_JURISDICTION', weight: 30, detail: `Jurisdiction ${hit} is FATF Grey List / Offshore Secrecy.` });
  } else if (ELEVATED_COUNTRIES.has(incCountry) || ELEVATED_COUNTRIES.has(opCountry)) {
    const hit = ELEVATED_COUNTRIES.has(incCountry) ? incCountry : opCountry;
    score += 12;
    factors.push({ code: 'ELEVATED_JURISDICTION', weight: 12, detail: `Cross-border corridor ${hit} carries elevated AML monitoring.` });
  }

  // 2. Industry / MCC Risk
  if (PROHIBITED_MCCS.has(mcc)) {
    score += 100;
    factors.push({ code: 'PROHIBITED_INDUSTRY', weight: 100, detail: `Industry/MCC ${mcc} is prohibited under BSA/AML policy.` });
    statutoryBlockers.push(`PROHIBITED_INDUSTRY:${mcc}`);
  } else if (HIGH_RISK_MCCS.has(mcc)) {
    score += 25;
    factors.push({ code: 'HIGH_RISK_INDUSTRY', weight: 25, detail: `Industry/MCC ${mcc} (VASP/MSB/Gambling/Bullion) requires EDD.` });
  } else if (MEDIUM_RISK_MCCS.has(mcc)) {
    score += 10;
    factors.push({ code: 'MEDIUM_RISK_INDUSTRY', weight: 10, detail: `Industry/MCC ${mcc} carries moderate chargeback/AML risk.` });
  }

  // 3. Registry & Corporate Standing Risk
  if (registryReport) {
    if (!registryReport.standingValid) {
      score += 45;
      factors.push({
        code: `REGISTRY_STANDING_${registryReport.standing}`,
        weight: 45,
        detail: `Entity standing is ${registryReport.standing}.`,
      });
      statutoryBlockers.push(`INACTIVE_ENTITY_STANDING:${registryReport.standing}`);
    }
    if (!registryReport.taxCheck.valid) {
      score += 25;
      factors.push({
        code: 'TAX_ID_CHECKSUM_FAILED',
        weight: 25,
        detail: `Tax/Registry ID failed deterministic validation (${registryReport.taxCheck.reason}).`,
      });
    }
    if (registryReport.leiCheck && !registryReport.leiCheck.valid) {
      score += 10;
      factors.push({
        code: 'LEI_CHECKSUM_FAILED',
        weight: 10,
        detail: `LEI failed ISO 17442 MOD 97-10 validation.`,
      });
    }
    if (registryReport.isMailDropAddress) {
      score += 10;
      factors.push({
        code: 'VIRTUAL_OR_MAIL_DROP_ADDRESS',
        weight: 10,
        detail: 'Registered address matched virtual office / mail-drop heuristic.',
      });
    }
  }

  // 4. UBO & Control Prong Risk
  if (uboReport) {
    if (uboReport.hasSanctionedUbo) {
      score += 100;
      factors.push({ code: 'SANCTIONED_UBO', weight: 100, detail: 'Sanctioned natural person or holding company detected in UBO graph.' });
      statutoryBlockers.push('SANCTIONED_UBO');
    }
    if (uboReport.hasPepUbo) {
      score += 22;
      factors.push({ code: 'PEP_BENEFICIAL_OWNER', weight: 22, detail: 'Politically Exposed Person (PEP) present in UBO/Control structure.' });
    }
    if (uboReport.hasAdverseMediaUbo) {
      score += 18;
      factors.push({ code: 'ADVERSE_MEDIA_HIT', weight: 18, detail: 'Adverse AML/financial crime media hit on beneficial owner.' });
    }
    if (uboReport.opaqueLayers.length > 0) {
      score += 20;
      factors.push({
        code: 'OPAQUE_OWNERSHIP_STRUCTURE',
        weight: 20,
        detail: `${uboReport.opaqueLayers.length} opaque holding layer(s) with unmapped ownership.`,
      });
    }
    if (uboReport.controlPersons.length === 0) {
      score += 15;
      factors.push({ code: 'CONTROL_PRONG_MISSING', weight: 15, detail: 'No verified Senior Managing Official / Control Person designated.' });
    }
  }

  // 5. Shell-Company Velocity Heuristic (young entity + large expected monthly volume)
  const incAgeDays = daysSinceIso(app.incorporatedAt);
  const monthlyVolCents = Number(app.expectedMonthlyVolumeCents || 0);
  if (incAgeDays !== null && incAgeDays < 90 && monthlyVolCents >= 50000000) {
    score += 18;
    factors.push({
      code: 'SHELF_COMPANY_HIGH_VELOCITY',
      weight: 18,
      detail: `Entity age ${incAgeDays}d (<90d) with expected volume $${(monthlyVolCents / 100).toLocaleString('en-US')}/mo.`,
    });
  } else if (monthlyVolCents >= 100000000) {
    score += 10;
    factors.push({
      code: 'HIGH_TRANSACTION_VOLUME',
      weight: 10,
      detail: `Expected volume >= $1,000,000/mo triggers heightened transaction monitoring.`,
    });
  }

  const finalScore = Math.min(100, score);
  let riskTier = 'LOW';
  let diligenceLevel = 'SDD';

  if (statutoryBlockers.length > 0) {
    riskTier = 'PROHIBITED';
    diligenceLevel = 'PROHIBITED';
  } else if (finalScore >= 60 || (uboReport && uboReport.hasPepUbo)) {
    riskTier = 'HIGH';
    diligenceLevel = 'EDD';
  } else if (finalScore >= 30) {
    riskTier = 'MEDIUM';
    diligenceLevel = 'CDD';
  }

  const requiredDocuments = getRequiredDocumentsForTier(riskTier, mcc);
  const verifiedTypes = new Set(
    (app.documents || [])
      .filter((d) => d.status === 'VERIFIED')
      .map((d) => d.docType)
  );
  const missingDocuments = requiredDocuments.filter((reqDoc) => reqDoc.mandatory && !verifiedTypes.has(reqDoc.docType));

  return {
    score: finalScore,
    riskTier,
    diligenceLevel,
    recommendedUboThresholdBps: riskTier === 'HIGH' ? 1000 : 2500,
    periodicReviewMonths: PERIODIC_REVIEW_MONTHS[riskTier],
    statutoryBlockers,
    hasStatutoryBlockers: statutoryBlockers.length > 0,
    factors,
    requiredDocuments,
    missingDocuments,
    allMandatoryDocsVerified: missingDocuments.length === 0,
    assessedAt: new Date().toISOString(),
  };
}

module.exports = {
  PROHIBITED_COUNTRIES,
  HIGH_RISK_COUNTRIES,
  PROHIBITED_MCCS,
  HIGH_RISK_MCCS,
  PERIODIC_REVIEW_MONTHS,
  getRequiredDocumentsForTier,
  calculateAmlRisk,
};
