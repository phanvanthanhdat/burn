'use strict';

const DAY_MS = 24 * 60 * 60 * 1000;

const STATUTORY_WAIVER_TYPES = [
  'CONDITIONAL_PROGRESS',
  'UNCONDITIONAL_PROGRESS',
  'CONDITIONAL_FINAL',
  'UNCONDITIONAL_FINAL',
];

const STATE_STATUTES = {
  CA: {
    stateCode: 'CA',
    name: 'California',
    citation: 'Cal. Civ. Code §§ 8122, 8132–8138, 8200, 8414',
    ntoRequiredForSubs: true,
    ntoDaysFromFirstFurnishing: 20,
    ntoCertifiedMailRequired: true,
    lienFilingDaysFromCompletion: 90,
    lienFilingDaysAfterNoc: 30,
    mandatoryStatutoryForms: true,
    notarizationRequired: false,
    swornStatementRequired: false,
    noLienClauseVoid: true,
    maxRetainageBps: 1000,
    estimateToleranceBps: null,
    forms: {
      CONDITIONAL_PROGRESS: 'CA_8132_COND_PROG',
      UNCONDITIONAL_PROGRESS: 'CA_8134_UNCOND_PROG',
      CONDITIONAL_FINAL: 'CA_8136_COND_FINAL',
      UNCONDITIONAL_FINAL: 'CA_8138_UNCOND_FINAL',
    },
  },
  TX: {
    stateCode: 'TX',
    name: 'Texas',
    citation: 'Tex. Prop. Code Ch. 53 (§§ 53.056, 53.101, 53.284; HB 2237)',
    ntoRequiredForSubs: true,
    ntoDaysFromFirstFurnishing: 75,
    ntoCertifiedMailRequired: true,
    lienFilingDaysFromCompletion: 105,
    lienFilingDaysAfterNoc: 30,
    mandatoryStatutoryForms: true,
    notarizationRequired: false,
    swornStatementRequired: false,
    noLienClauseVoid: true,
    maxRetainageBps: 1000,
    estimateToleranceBps: null,
    forms: {
      CONDITIONAL_PROGRESS: 'TX_53_284_COND_PROG',
      UNCONDITIONAL_PROGRESS: 'TX_53_284_UNCOND_PROG',
      CONDITIONAL_FINAL: 'TX_53_284_COND_FINAL',
      UNCONDITIONAL_FINAL: 'TX_53_284_UNCOND_FINAL',
    },
  },
  FL: {
    stateCode: 'FL',
    name: 'Florida',
    citation: 'Fla. Stat. Ch. 713 (§§ 713.06, 713.08, 713.20)',
    ntoRequiredForSubs: true,
    ntoDaysFromFirstFurnishing: 45,
    ntoCertifiedMailRequired: true,
    lienFilingDaysFromCompletion: 90,
    lienFilingDaysAfterNoc: null,
    mandatoryStatutoryForms: true,
    notarizationRequired: false,
    swornStatementRequired: false,
    noLienClauseVoid: true,
    maxRetainageBps: 1000,
    estimateToleranceBps: null,
    forms: {
      CONDITIONAL_PROGRESS: 'FL_713_20_COND_PROG',
      UNCONDITIONAL_PROGRESS: 'FL_713_20_UNCOND_PROG',
      CONDITIONAL_FINAL: 'FL_713_20_COND_FINAL',
      UNCONDITIONAL_FINAL: 'FL_713_20_UNCOND_FINAL',
    },
  },
  NY: {
    stateCode: 'NY',
    name: 'New York',
    citation: 'N.Y. Lien Law §§ 10, 34; N.Y. Gen. Bus. Law § 756-c (5% Retainage Cap)',
    ntoRequiredForSubs: false,
    ntoDaysFromFirstFurnishing: null,
    ntoCertifiedMailRequired: false,
    lienFilingDaysFromCompletion: 240,
    lienFilingDaysAfterNoc: null,
    mandatoryStatutoryForms: false,
    notarizationRequired: false,
    swornStatementRequired: false,
    noLienClauseVoid: true,
    maxRetainageBps: 500,
    estimateToleranceBps: null,
    forms: {
      CONDITIONAL_PROGRESS: 'NY_CUSTOM_COND_PROG',
      UNCONDITIONAL_PROGRESS: 'NY_CUSTOM_UNCOND_PROG',
      CONDITIONAL_FINAL: 'NY_CUSTOM_COND_FINAL',
      UNCONDITIONAL_FINAL: 'NY_CUSTOM_UNCOND_FINAL',
    },
  },
  IL: {
    stateCode: 'IL',
    name: 'Illinois',
    citation: '770 ILCS 60/1.1, 60/5 (Sworn Statement), 60/24',
    ntoRequiredForSubs: true,
    ntoDaysFromFirstFurnishing: 90,
    ntoCertifiedMailRequired: true,
    lienFilingDaysFromCompletion: 120,
    lienFilingDaysAfterNoc: null,
    mandatoryStatutoryForms: false,
    notarizationRequired: false,
    swornStatementRequired: true,
    noLienClauseVoid: true,
    maxRetainageBps: 1000,
    estimateToleranceBps: null,
    forms: {
      CONDITIONAL_PROGRESS: 'IL_60_COND_PROG',
      UNCONDITIONAL_PROGRESS: 'IL_60_UNCOND_PROG',
      CONDITIONAL_FINAL: 'IL_60_COND_FINAL',
      UNCONDITIONAL_FINAL: 'IL_60_UNCOND_FINAL',
    },
  },
  GA: {
    stateCode: 'GA',
    name: 'Georgia',
    citation: 'O.C.G.A. §§ 44-14-361.5, 44-14-366 (90-Day Nonpayment Affidavit)',
    ntoRequiredForSubs: true,
    ntoDaysFromFirstFurnishing: 30,
    ntoCertifiedMailRequired: true,
    lienFilingDaysFromCompletion: 90,
    lienFilingDaysAfterNoc: null,
    mandatoryStatutoryForms: true,
    notarizationRequired: false,
    swornStatementRequired: false,
    noLienClauseVoid: true,
    maxRetainageBps: 1000,
    estimateToleranceBps: null,
    forms: {
      CONDITIONAL_PROGRESS: 'GA_44_14_366_INTERIM',
      UNCONDITIONAL_PROGRESS: 'GA_44_14_366_INTERIM_UNCOND',
      CONDITIONAL_FINAL: 'GA_44_14_366_FINAL',
      UNCONDITIONAL_FINAL: 'GA_44_14_366_FINAL_UNCOND',
    },
  },
  AZ: {
    stateCode: 'AZ',
    name: 'Arizona',
    citation: 'A.R.S. §§ 33-992.01 (20-Day Notice / 120% Estimate Rule), 33-1008',
    ntoRequiredForSubs: true,
    ntoDaysFromFirstFurnishing: 20,
    ntoCertifiedMailRequired: true,
    lienFilingDaysFromCompletion: 120,
    lienFilingDaysAfterNoc: 60,
    mandatoryStatutoryForms: true,
    notarizationRequired: false,
    swornStatementRequired: false,
    noLienClauseVoid: true,
    maxRetainageBps: 1000,
    estimateToleranceBps: 12000,
    forms: {
      CONDITIONAL_PROGRESS: 'AZ_33_1008_COND_PROG',
      UNCONDITIONAL_PROGRESS: 'AZ_33_1008_UNCOND_PROG',
      CONDITIONAL_FINAL: 'AZ_33_1008_COND_FINAL',
      UNCONDITIONAL_FINAL: 'AZ_33_1008_UNCOND_FINAL',
    },
  },
  MS: {
    stateCode: 'MS',
    name: 'Mississippi',
    citation: 'Miss. Code Ann. §§ 85-7-405, 85-7-433 (Mandatory Notarized Statutory Waiver)',
    ntoRequiredForSubs: true,
    ntoDaysFromFirstFurnishing: 30,
    ntoCertifiedMailRequired: true,
    lienFilingDaysFromCompletion: 90,
    lienFilingDaysAfterNoc: null,
    mandatoryStatutoryForms: true,
    notarizationRequired: true,
    swornStatementRequired: false,
    noLienClauseVoid: true,
    maxRetainageBps: 500,
    estimateToleranceBps: null,
    forms: {
      CONDITIONAL_PROGRESS: 'MS_85_7_433_INTERIM',
      UNCONDITIONAL_PROGRESS: 'MS_85_7_433_INTERIM_UNCOND',
      CONDITIONAL_FINAL: 'MS_85_7_433_FINAL',
      UNCONDITIONAL_FINAL: 'MS_85_7_433_FINAL_UNCOND',
    },
  },
};

function getStateStatute(stateCode) {
  const code = String(stateCode || '').trim().toUpperCase();
  const rule = STATE_STATUTES[code];
  if (!rule) {
    const err = new Error(`Unsupported jurisdiction stateCode: ${stateCode}`);
    err.status = 400;
    err.code = 'INVALID_STATE_JURISDICTION';
    throw err;
  }
  return rule;
}

function listStateStatutes() {
  return Object.values(STATE_STATUTES);
}

function addDaysIso(dateStr, days) {
  const ms = Date.parse(dateStr);
  if (!Number.isFinite(ms)) return null;
  return new Date(ms + days * DAY_MS).toISOString().slice(0, 10);
}

function calculateStatutoryDeadlines(input) {
  const rule = getStateStatute(input.stateCode);
  const role = String(input.role || 'TIER1_SUB').trim().toUpperCase();
  const firstFurnishingDate = input.firstFurnishingDate || null;
  const lastFurnishingDate = input.lastFurnishingDate || null;
  const noticeOfCompletionDate = input.noticeOfCompletionDate || null;
  const asOfMs = input.asOfDate ? Date.parse(input.asOfDate) : Date.now();

  const ntoRequired = Boolean(rule.ntoRequiredForSubs && role !== 'GC');
  let ntoDueDate = null;
  let daysUntilNtoDue = null;
  let ntoStatus = 'NOT_REQUIRED';

  if (ntoRequired && firstFurnishingDate) {
    ntoDueDate = addDaysIso(firstFurnishingDate, rule.ntoDaysFromFirstFurnishing);
    if (ntoDueDate) {
      daysUntilNtoDue = Math.ceil((Date.parse(`${ntoDueDate}T23:59:59Z`) - asOfMs) / DAY_MS);
      if (daysUntilNtoDue < 0) ntoStatus = 'OVERDUE';
      else if (daysUntilNtoDue <= 7) ntoStatus = 'DUE_SOON';
      else ntoStatus = 'ON_TRACK';
    }
  } else if (ntoRequired) {
    ntoStatus = 'PENDING_START_DATE';
  }

  let lienFilingDueDate = null;
  let daysUntilLienExpiry = null;
  let lienBasis = 'LAST_FURNISHING';
  if (noticeOfCompletionDate && rule.lienFilingDaysAfterNoc) {
    lienFilingDueDate = addDaysIso(noticeOfCompletionDate, rule.lienFilingDaysAfterNoc);
    lienBasis = 'NOTICE_OF_COMPLETION_SHORTENED';
  } else if (lastFurnishingDate) {
    lienFilingDueDate = addDaysIso(lastFurnishingDate, rule.lienFilingDaysFromCompletion);
  }
  if (lienFilingDueDate) {
    daysUntilLienExpiry = Math.ceil((Date.parse(`${lienFilingDueDate}T23:59:59Z`) - asOfMs) / DAY_MS);
  }

  return {
    stateCode: rule.stateCode,
    stateName: rule.name,
    citation: rule.citation,
    role,
    ntoRequired,
    ntoDaysFromFirstFurnishing: rule.ntoDaysFromFirstFurnishing,
    ntoCertifiedMailRequired: rule.ntoCertifiedMailRequired,
    ntoDueDate,
    daysUntilNtoDue,
    ntoStatus,
    lienFilingDaysFromCompletion: rule.lienFilingDaysFromCompletion,
    lienFilingDaysAfterNoc: rule.lienFilingDaysAfterNoc,
    lienBasis,
    lienFilingDueDate,
    daysUntilLienExpiry,
    mandatoryStatutoryForms: rule.mandatoryStatutoryForms,
    notarizationRequired: rule.notarizationRequired,
    swornStatementRequired: rule.swornStatementRequired,
    maxRetainageBps: rule.maxRetainageBps,
    estimateToleranceBps: rule.estimateToleranceBps,
    forms: rule.forms,
  };
}

function lintSubcontractCompliance(input) {
  const rule = getStateStatute(input.stateCode);
  const violations = [];

  if (input.waiveLienRightsInAdvance && rule.noLienClauseVoid) {
    violations.push({
      code: 'NO_LIEN_CLAUSE_VOID_BY_STATUTE',
      severity: 'BLOCKER',
      message: `${rule.name} (${rule.citation}) voids advance/prospective "no-lien" clauses in subcontracts.`,
    });
  }

  const retainageBps = Number(input.retainageBps ?? 0);
  if (!Number.isInteger(retainageBps) || retainageBps < 0 || retainageBps > 5000) {
    violations.push({
      code: 'INVALID_RETAINAGE_BPS',
      severity: 'BLOCKER',
      message: 'retainageBps must be an integer between 0 and 5000.',
    });
  } else if (retainageBps > rule.maxRetainageBps) {
    violations.push({
      code: 'RETAINAGE_EXCEEDS_STATUTORY_CAP',
      severity: 'BLOCKER',
      message: `Retainage ${retainageBps} bps exceeds ${rule.name} statutory maximum of ${rule.maxRetainageBps} bps (${rule.citation}).`,
    });
  }

  if (input.useCustomNonStatutoryWaiver && rule.mandatoryStatutoryForms) {
    violations.push({
      code: 'NON_STATUTORY_WAIVER_FORM_FORBIDDEN',
      severity: 'BLOCKER',
      message: `${rule.name} mandates exact statutory lien waiver language (${rule.citation}); custom non-statutory forms are unenforceable.`,
    });
  }

  if (rule.swornStatementRequired && input.requireSwornStatement === false) {
    violations.push({
      code: 'IL_SWORN_STATEMENT_REQUIRED',
      severity: 'BLOCKER',
      message: `${rule.name} (${rule.citation}) requires a Sworn Contractor Statement listing all lower-tier subcontractors before payment.`,
    });
  }

  if (rule.notarizationRequired && input.skipNotarization === true) {
    violations.push({
      code: 'NOTARIZATION_CANNOT_BE_WAIVED',
      severity: 'BLOCKER',
      message: `${rule.name} (${rule.citation}) mandates statutory notarization on interim/final lien waivers.`,
    });
  }

  return {
    passed: violations.length === 0,
    stateCode: rule.stateCode,
    citation: rule.citation,
    violations,
  };
}

function getStatutoryFormCode(stateCode, waiverType) {
  const rule = getStateStatute(stateCode);
  const wt = String(waiverType || '').trim().toUpperCase();
  if (!STATUTORY_WAIVER_TYPES.includes(wt)) {
    const err = new Error(`Invalid waiverType: ${waiverType}`);
    err.status = 400;
    err.code = 'INVALID_WAIVER_TYPE';
    throw err;
  }
  return rule.forms[wt];
}

module.exports = {
  STATUTORY_WAIVER_TYPES,
  STATE_STATUTES,
  getStateStatute,
  listStateStatutes,
  calculateStatutoryDeadlines,
  lintSubcontractCompliance,
  getStatutoryFormCode,
};
