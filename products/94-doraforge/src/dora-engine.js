'use strict';

const EU_MEMBER_STATES = new Set([
  'AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR', 'DE', 'GR', 'HU',
  'IE', 'IT', 'LV', 'LT', 'LU', 'MT', 'NL', 'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE',
]);

const DORA_ENTITY_TYPES = [
  { code: 'CREDIT_INSTITUTION', name: 'Credit Institution (Bank)', esa: 'EBA', defaultTlptMandatory: true },
  { code: 'PAYMENT_INSTITUTION', name: 'Payment Institution (PSD2)', esa: 'EBA', defaultTlptMandatory: true },
  { code: 'EMONEY_INSTITUTION', name: 'Electronic Money Institution', esa: 'EBA', defaultTlptMandatory: false },
  { code: 'INVESTMENT_FIRM', name: 'MiFID II Investment Firm', esa: 'ESMA', defaultTlptMandatory: true },
  { code: 'INSURANCE_UNDERTAKING', name: 'Insurance / Reinsurance Undertaking', esa: 'EIOPA', defaultTlptMandatory: true },
  { code: 'CASP_CRYPTO', name: 'MiCA Crypto-Asset Service Provider (CASP)', esa: 'ESMA', defaultTlptMandatory: false },
  { code: 'CSD', name: 'Central Securities Depository', esa: 'ESMA', defaultTlptMandatory: true },
  { code: 'CCP', name: 'Central Counterparty', esa: 'ESMA', defaultTlptMandatory: true },
  { code: 'AIFM_UCITS', name: 'AIFM / UCITS Management Company', esa: 'ESMA', defaultTlptMandatory: false },
];

const ICT_SERVICE_TYPES = [
  { code: 'S01', name: 'ICT Project Management & Advisory' },
  { code: 'S04', name: 'ICT Infrastructure & Cloud IaaS/PaaS' },
  { code: 'S06', name: 'Core Banking / Payment Processing SaaS' },
  { code: 'S07', name: 'Network & Telecommunications Connectivity' },
  { code: 'S08', name: 'Identity, Access & Security Operations (SOC/IAM)' },
  { code: 'S11', name: 'Data Analytics, Warehouse & Regulatory Reporting' },
  { code: 'S14', name: 'Card Issuing, Acquiring & Clearing Gateways' },
  { code: 'S18', name: 'Backup, Disaster Recovery & Vault Hosting' },
  { code: 'S19', name: 'AI / Machine-Learning Fraud & Risk Scoring' },
];

const ART30_2_MANDATORY_CLAUSES = [
  'serviceDescription',
  'dataLocations',
  'dataProtectionAndAvailability',
  'slaTargets',
  'incidentAssistance',
  'cooperationWithAuthorities',
  'terminationRights',
  'securityTrainingAwareness',
];

const ART30_3_CIF_MANDATORY_CLAUSES = [
  'unrestrictedAuditRights',
  'subcontractingApprovalAndFlowdown',
  'exitStrategyAndTransitionPeriod',
  'tlptParticipationClause',
  'businessContinuityTesting',
  'noticePeriodForMaterialChanges',
];

const NON_WAIVABLE_CODES = new Set([
  'ART30_3_CIF_CLAUSE_MISSING',
  'ART19_4H_INITIAL_NOTIFICATION',
  'INVALID_LEI_STATUTORY',
  'TLPT_INDEPENDENCE_VIOLATION',
]);

function isValidEuMemberState(code) {
  return EU_MEMBER_STATES.has(String(code || '').trim().toUpperCase());
}

function expandAlphanumericForMod97(str) {
  let out = '';
  for (const ch of str) {
    const code = ch.charCodeAt(0);
    if (code >= 48 && code <= 57) {
      out += ch;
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
  if (!/^[0-9A-Z]{18}$/.test(clean)) {
    throw new Error('LEI base must be exactly 18 uppercase alphanumeric characters');
  }
  const expanded = expandAlphanumericForMod97(`${clean}00`);
  const rem = BigInt(expanded) % 97n;
  const check = 98n - rem;
  return check.toString().padStart(2, '0');
}

function validateLei(rawLei) {
  const normalized = String(rawLei || '').trim().toUpperCase();
  if (!/^[0-9A-Z]{18}[0-9]{2}$/.test(normalized)) {
    return {
      valid: false,
      normalized,
      error: 'LEI must be 20 uppercase characters: 18 alphanumeric + 2 check digits (ISO 17442)',
    };
  }
  const expanded = expandAlphanumericForMod97(normalized);
  if (!expanded) {
    return { valid: false, normalized, error: 'LEI contains unsupported characters' };
  }
  const mod = BigInt(expanded) % 97n;
  if (mod !== 1n) {
    const expectedCheck = computeLeiCheckDigits(normalized.slice(0, 18));
    return {
      valid: false,
      normalized,
      expectedCheckDigits: expectedCheck,
      error: `ISO 7064 Mod-97-10 check-digit mismatch (expected ${expectedCheck}, got ${normalized.slice(18)})`,
    };
  }
  return {
    valid: true,
    normalized,
    louPrefix: normalized.slice(0, 4),
    checkDigits: normalized.slice(18),
  };
}

function toBigIntStrict(value, fieldName = 'amount') {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number' && Number.isInteger(value)) return BigInt(value);
  if (typeof value === 'string' && /^-?\d+$/.test(value.trim())) return BigInt(value.trim());
  const err = new Error(`Invalid integer value for ${fieldName}`);
  err.status = 422;
  err.code = 'INVALID_INTEGER_AMOUNT';
  throw err;
}

function lintIctContractClauses(input) {
  const supportsCif = Boolean(input.supportsCif);
  const clauses = input.clauses && typeof input.clauses === 'object' ? input.clauses : {};
  const missingArt30_2 = [];
  const missingArt30_3 = [];
  const violations = [];
  const warnings = [];

  for (const key of ART30_2_MANDATORY_CLAUSES) {
    if (clauses[key] !== true) {
      missingArt30_2.push(key);
    }
  }
  if (missingArt30_2.length > 0) {
    violations.push({
      code: 'ART30_2_CLAUSE_MISSING',
      severity: 'HIGH',
      nonWaivable: false,
      message: `Missing DORA Art. 30(2) mandatory ICT clauses: ${missingArt30_2.join(', ')}`,
      missingClauses: missingArt30_2,
    });
  }

  if (supportsCif) {
    for (const key of ART30_3_CIF_MANDATORY_CLAUSES) {
      if (clauses[key] !== true) {
        missingArt30_3.push(key);
      }
    }
    if (missingArt30_3.length > 0) {
      violations.push({
        code: 'ART30_3_CIF_CLAUSE_MISSING',
        severity: 'CRITICAL',
        nonWaivable: true,
        message: `Missing non-waivable DORA Art. 30(3) CIF contractual clauses: ${missingArt30_3.join(', ')}`,
        missingClauses: missingArt30_3,
      });
    }
  }

  const subcontractors = Array.isArray(input.subcontractors) ? input.subcontractors : [];
  let maxChainDepth = 1;
  for (const sub of subcontractors) {
    const rank = Number(sub.rank || 2);
    if (rank > maxChainDepth) maxChainDepth = rank;
    if (sub.lei) {
      const leiCheck = validateLei(sub.lei);
      if (!leiCheck.valid) {
        violations.push({
          code: 'INVALID_SUBCONTRACTOR_LEI',
          severity: 'CRITICAL',
          nonWaivable: true,
          message: `4th-party subcontractor "${sub.name || sub.lei}" has invalid ISO 17442 LEI: ${leiCheck.error}`,
        });
      }
    } else if (supportsCif) {
      violations.push({
        code: 'MISSING_SUBCONTRACTOR_LEI',
        severity: 'HIGH',
        nonWaivable: false,
        message: `CIF 4th-party subcontractor "${sub.name || 'unnamed'}" is missing ISO 17442 LEI for ESA RoI B_05.02`,
      });
    }
  }

  if (maxChainDepth > 3) {
    warnings.push({
      code: 'DEEP_SUBCONTRACTING_CHAIN',
      message: `ICT subcontracting chain depth (${maxChainDepth}) exceeds 3 tiers — enhanced DORA Art. 29 monitoring required`,
    });
  }

  const storageCountries = Array.isArray(input.dataStorageCountries)
    ? input.dataStorageCountries.map((c) => String(c).toUpperCase())
    : [];
  if (storageCountries.length === 0) {
    warnings.push({
      code: 'DATA_LOCATION_UNSPECIFIED',
      message: 'Art. 30(2)(b) data processing/storage country list is empty',
    });
  }
  const nonEuCountries = storageCountries.filter((c) => !EU_MEMBER_STATES.has(c));
  if (supportsCif && nonEuCountries.length > 0 && !input.thirdCountryTransferSafeguard) {
    warnings.push({
      code: 'THIRD_COUNTRY_DATA_TRANSFER',
      message: `CIF data processed outside EU-27 (${nonEuCountries.join(', ')}) without documented Art. 28(8) safeguard`,
    });
  }

  if (supportsCif && !input.exitPlanTestedAt) {
    warnings.push({
      code: 'EXIT_PLAN_UNTESTED',
      message: 'CIF contract lacks a recorded Art. 28(8) tested exit/transition plan date',
    });
  }

  const compliant = violations.length === 0;
  return {
    compliant,
    supportsCif,
    art30_2Passed: missingArt30_2.length === 0,
    art30_3Passed: !supportsCif || missingArt30_3.length === 0,
    missingArt30_2,
    missingArt30_3,
    maxChainDepth,
    nonEuCountries,
    violations,
    warnings,
  };
}

function computeConcentrationAndSubcontracting(contracts, providers) {
  const providerById = new Map((providers || []).map((p) => [p.id, p]));
  const cifContracts = (contracts || []).filter((c) => c.supportsCif && c.status !== 'TERMINATED');
  let totalCifSpendCents = 0n;
  const spendByProvider = new Map();
  const fourthPartyMap = new Map();

  for (const c of cifContracts) {
    const spend = toBigIntStrict(c.annualSpendCents || '0', 'annualSpendCents');
    totalCifSpendCents += spend;
    spendByProvider.set(c.providerId, (spendByProvider.get(c.providerId) || 0n) + spend);

    const tier1Provider = providerById.get(c.providerId);
    const seenSubLeis = new Set();
    for (const sub of c.subcontractors || []) {
      const subLei = String(sub.lei || '').toUpperCase();
      if (!subLei || seenSubLeis.has(subLei)) continue;
      seenSubLeis.add(subLei);
      if (!fourthPartyMap.has(subLei)) {
        fourthPartyMap.set(subLei, {
          lei: subLei,
          name: sub.name || subLei,
          dependentContractIds: [],
          dependentTier1ProviderIds: new Set(),
          indirectSpendCents: 0n,
        });
      }
      const entry = fourthPartyMap.get(subLei);
      entry.dependentContractIds.push(c.id);
      if (tier1Provider) entry.dependentTier1ProviderIds.add(tier1Provider.id);
      entry.indirectSpendCents += spend;
    }
  }

  const providerShares = [];
  let hhiBps = 0n;
  let maxShareBps = 0n;
  const concentrationAlerts = [];

  for (const [providerId, spend] of spendByProvider.entries()) {
    const prov = providerById.get(providerId);
    const shareBps =
      totalCifSpendCents > 0n ? (spend * 10000n + totalCifSpendCents / 2n) / totalCifSpendCents : 0n;
    hhiBps += (shareBps * shareBps) / 10000n;
    if (shareBps > maxShareBps) maxShareBps = shareBps;
    const item = {
      providerId,
      providerName: prov ? prov.name : providerId,
      providerLei: prov ? prov.lei : null,
      isCtppDesignated: Boolean(prov && prov.isCtppDesignated),
      substitutability: prov ? prov.substitutability : 'MEDIUM',
      annualSpendCents: spend.toString(),
      shareBps: Number(shareBps),
    };
    providerShares.push(item);

    if (shareBps >= 4000n) {
      concentrationAlerts.push({
        code: 'SINGLE_PROVIDER_CONCENTRATION_HIGH',
        severity: 'HIGH',
        providerId,
        shareBps: Number(shareBps),
        message: `Provider "${item.providerName}" holds ${(Number(shareBps) / 100).toFixed(2)}% of total CIF ICT spend (>=40% DORA Art. 29 threshold)`,
      });
    }
    if (prov && prov.substitutability === 'NOT_SUBSTITUTABLE') {
      const hasUntestedExit = cifContracts.some((c) => c.providerId === providerId && !c.exitPlanTestedAt);
      if (hasUntestedExit) {
        concentrationAlerts.push({
          code: 'NON_SUBSTITUTABLE_NO_EXIT_TEST',
          severity: 'HIGH',
          providerId,
          message: `Non-substitutable CIF provider "${item.providerName}" has an untested exit plan`,
        });
      }
    }
  }

  const fourthPartyDependencies = [];
  for (const fp of fourthPartyMap.values()) {
    const shareBps =
      totalCifSpendCents > 0n
        ? (fp.indirectSpendCents * 10000n + totalCifSpendCents / 2n) / totalCifSpendCents
        : 0n;
    const rec = {
      lei: fp.lei,
      name: fp.name,
      dependentContracts: fp.dependentContractIds.length,
      dependentContractIds: fp.dependentContractIds,
      dependentTier1Providers: fp.dependentTier1ProviderIds.size,
      indirectSpendCents: fp.indirectSpendCents.toString(),
      indirectShareBps: Number(shareBps),
    };
    fourthPartyDependencies.push(rec);
    if (rec.dependentContracts >= 2) {
      concentrationAlerts.push({
        code: 'FOURTH_PARTY_CONCENTRATION_ALERT',
        severity: 'HIGH',
        subcontractorLei: rec.lei,
        message: `Hidden 4th-party concentration: "${rec.name}" (${rec.lei}) underpins ${rec.dependentContracts} CIF contracts across ${rec.dependentTier1Providers} Tier-1 provider(s)`,
      });
    }
  }

  const hhiNum = Number(hhiBps);
  const concentrationBand =
    hhiNum >= 2500 ? 'HIGHLY_CONCENTRATED' : hhiNum >= 1500 ? 'MODERATELY_CONCENTRATED' : 'DIVERSIFIED';

  return {
    cifContractCount: cifContracts.length,
    totalCifSpendCents: totalCifSpendCents.toString(),
    hhiBps: hhiNum,
    maxSingleProviderShareBps: Number(maxShareBps),
    concentrationBand,
    providerShares: providerShares.sort((a, b) => b.shareBps - a.shareBps),
    fourthPartyDependencies: fourthPartyDependencies.sort((a, b) => b.dependentContracts - a.dependentContracts),
    alerts: concentrationAlerts,
  };
}

function classifyMajorIctIncident(input) {
  const criticalServicesAffected = Boolean(input.criticalServicesAffected);
  const maliciousUnauthorizedAccess = Boolean(input.maliciousUnauthorizedAccess);
  const clientsAffectedCount = Number(input.clientsAffectedCount || 0);
  const clientsAffectedBps = Number(input.clientsAffectedBps || 0);
  const serviceDowntimeMinutes = Number(input.serviceDowntimeMinutes || 0);
  const incidentDurationMinutes = Number(input.incidentDurationMinutes || 0);
  const affectedMemberStates = Array.isArray(input.affectedMemberStates)
    ? Array.from(new Set(input.affectedMemberStates.map((s) => String(s).trim().toUpperCase()).filter(Boolean)))
    : [];
  const dataLossImpact = Boolean(input.dataLossImpact);
  const estimatedLossCents = toBigIntStrict(input.estimatedLossCents || '0', 'estimatedLossCents');
  const reputationalImpact = Boolean(input.reputationalImpact);

  const triggeredCriteria = [];
  if (clientsAffectedCount >= 100000 || clientsAffectedBps >= 1000) {
    triggeredCriteria.push('CLIENTS_AFFECTED');
  }
  if (serviceDowntimeMinutes >= 120 || incidentDurationMinutes >= 1440) {
    triggeredCriteria.push('DURATION_DOWNTIME');
  }
  if (affectedMemberStates.length >= 2) {
    triggeredCriteria.push('GEOGRAPHIC_SPREAD');
  }
  if (dataLossImpact) {
    triggeredCriteria.push('DATA_LOSSES');
  }
  if (estimatedLossCents >= 10000000n) {
    triggeredCriteria.push('ECONOMIC_IMPACT');
  }
  if (reputationalImpact) {
    triggeredCriteria.push('REPUTATIONAL_IMPACT');
  }

  let classification = 'NON_MAJOR_INCIDENT';
  let triggerBasis = 'BELOW_RTS_2024_1772_THRESHOLDS';
  if (criticalServicesAffected && maliciousUnauthorizedAccess) {
    classification = 'MAJOR_INCIDENT';
    triggerBasis = 'RTS_ART8_2_MALICIOUS_ACCESS';
  } else if (criticalServicesAffected && triggeredCriteria.length >= 2) {
    classification = 'MAJOR_INCIDENT';
    triggerBasis = 'RTS_ART8_1_CRITICAL_PLUS_2_CRITERIA';
  }

  const detectedMs = Date.parse(input.detectedAt || new Date().toISOString());
  const classifiedMs = Date.parse(input.classifiedAt || new Date().toISOString());
  if (!Number.isFinite(detectedMs) || !Number.isFinite(classifiedMs)) {
    const err = new Error('detectedAt and classifiedAt must be valid ISO-8601 timestamps');
    err.status = 422;
    err.code = 'INVALID_INCIDENT_TIMESTAMP';
    throw err;
  }
  if (classifiedMs < detectedMs) {
    const err = new Error('classifiedAt cannot precede detectedAt');
    err.status = 422;
    err.code = 'INVALID_INCIDENT_TIMELINE';
    throw err;
  }

  const initialDueMs = Math.min(classifiedMs + 4 * 3600 * 1000, detectedMs + 24 * 3600 * 1000);
  const intermediateDueMs = classifiedMs + 72 * 3600 * 1000;
  const intermediateRefMs = input.intermediateSubmittedAt
    ? Date.parse(input.intermediateSubmittedAt)
    : classifiedMs;
  const finalDueMs = intermediateRefMs + 30 * 24 * 3600 * 1000;

  return {
    classification,
    isMajor: classification === 'MAJOR_INCIDENT',
    triggerBasis,
    criticalServicesAffected,
    maliciousUnauthorizedAccess,
    triggeredCriteria,
    triggeredCount: triggeredCriteria.length,
    estimatedLossCents: estimatedLossCents.toString(),
    deadlines: {
      initialDueAt: new Date(initialDueMs).toISOString(),
      intermediateDueAt: new Date(intermediateDueMs).toISOString(),
      finalDueAt: new Date(finalDueMs).toISOString(),
    },
  };
}

function buildIncidentProvisionJournalEntries(incident) {
  const grossLoss = toBigIntStrict(incident.estimatedLossCents || '0', 'estimatedLossCents');
  const recovery = toBigIntStrict(incident.insuranceRecoveryCents || '0', 'insuranceRecoveryCents');
  const effectiveRecovery = recovery > grossLoss ? grossLoss : recovery;
  const netProvision = grossLoss - effectiveRecovery;
  const lines = [];

  if (grossLoss > 0n) {
    lines.push({
      accountCode: '6410',
      accountName: 'ICT Operational Loss & DORA Incident Expense',
      side: 'DEBIT',
      amountCents: grossLoss.toString(),
    });
    if (effectiveRecovery > 0n) {
      lines.push({
        accountCode: '1245',
        accountName: 'Cyber Insurance & Vendor Indemnity Receivable',
        side: 'DEBIT',
        amountCents: effectiveRecovery.toString(),
      });
      lines.push({
        accountCode: '6415',
        accountName: 'ICT Operational Loss Recovery Offset',
        side: 'CREDIT',
        amountCents: effectiveRecovery.toString(),
      });
    }
    lines.push({
      accountCode: '2310',
      accountName: 'DORA Major Incident Provision & Regulatory Reserve',
      side: 'CREDIT',
      amountCents: grossLoss.toString(),
    });
  }

  let totalDebits = 0n;
  let totalCredits = 0n;
  for (const l of lines) {
    const amt = BigInt(l.amountCents);
    if (l.side === 'DEBIT') totalDebits += amt;
    else totalCredits += amt;
  }

  return {
    currency: 'EUR',
    balanced: totalDebits === totalCredits,
    totalDebitsCents: totalDebits.toString(),
    totalCreditsCents: totalCredits.toString(),
    netUninsuredLossCents: netProvision.toString(),
    lines,
  };
}

function evaluateTlptExercise(input, entity) {
  const errors = [];
  const testerLeiCheck = validateLei(input.testerLei);
  if (!testerLeiCheck.valid) {
    errors.push({
      code: 'INVALID_LEI_STATUTORY',
      message: `TLPT tester LEI invalid: ${testerLeiCheck.error}`,
    });
  }
  if (entity && testerLeiCheck.valid && testerLeiCheck.normalized === entity.lei) {
    errors.push({
      code: 'TLPT_INDEPENDENCE_VIOLATION',
      message: 'DORA Art. 27 independence breach: TLPT tester LEI cannot match the tested financial entity LEI',
    });
  }
  if (input.testerType === 'INTERNAL' && !String(input.ncaInternalApprovalRef || '').trim()) {
    errors.push({
      code: 'TLPT_INTERNAL_NCA_APPROVAL_REQUIRED',
      message: 'DORA Art. 27(2) requires explicit NCA approval reference when using internal TLPT testers',
    });
  }
  const completedMs = Date.parse(input.completedAt || new Date().toISOString());
  if (!Number.isFinite(completedMs)) {
    errors.push({ code: 'INVALID_TLPT_DATE', message: 'completedAt must be a valid ISO-8601 date' });
  }
  const nextDueAt = Number.isFinite(completedMs)
    ? new Date(completedMs + 1095 * 24 * 3600 * 1000).toISOString()
    : null;
  const openCriticalFindings = Number(input.openCriticalFindings || 0);
  const openHighFindings = Number(input.openHighFindings || 0);

  return {
    valid: errors.length === 0,
    testerLei: testerLeiCheck.normalized,
    nextDueAt,
    openCriticalFindings,
    openHighFindings,
    readyToSeal: errors.length === 0 && openCriticalFindings === 0,
    errors,
  };
}

module.exports = {
  EU_MEMBER_STATES,
  DORA_ENTITY_TYPES,
  ICT_SERVICE_TYPES,
  ART30_2_MANDATORY_CLAUSES,
  ART30_3_CIF_MANDATORY_CLAUSES,
  NON_WAIVABLE_CODES,
  isValidEuMemberState,
  computeLeiCheckDigits,
  validateLei,
  toBigIntStrict,
  lintIctContractClauses,
  computeConcentrationAndSubcontracting,
  classifyMajorIctIncident,
  buildIncidentProvisionJournalEntries,
  evaluateTlptExercise,
};
