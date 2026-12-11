'use strict';

const { sha256Hex, canonicalStringify } = require('./security');

// Official FedRAMP Rev. 5 baseline control totals & FedRAMP 20x KSI program counts
const FEDRAMP_BASELINES = {
  LI_SAAS: { label: 'FedRAMP LI-SaaS (Tailored)', totalControls: 125, annualAssessMinControls: 42, fipsHighWater: 'LOW' },
  LOW: { label: 'FedRAMP Rev. 5 Low', totalControls: 156, annualAssessMinControls: 52, fipsHighWater: 'LOW' },
  MODERATE: { label: 'FedRAMP Rev. 5 Moderate', totalControls: 323, annualAssessMinControls: 108, fipsHighWater: 'MODERATE' },
  HIGH: { label: 'FedRAMP Rev. 5 High', totalControls: 410, annualAssessMinControls: 137, fipsHighWater: 'HIGH' },
};

const IMPACT_ORDER = { LOW: 1, MODERATE: 2, HIGH: 3 };

// FedRAMP ConMon statutory vulnerability remediation SLAs (calendar days)
// Plus CISA BOD 22-01 Known Exploited Vulnerability (KEV) 14-day override
const POAM_SLA_DAYS = {
  HIGH: 30,
  MODERATE: 90,
  LOW: 180,
  CISA_KEV: 14,
};

// Authentic US sovereign cloud regions allowed for FedRAMP Moderate / High boundaries
const ALLOWED_US_REGIONS = new Set([
  'US_GOV_WEST_1',
  'US_GOV_EAST_1',
  'US_EAST_1',
  'US_EAST_2',
  'US_WEST_1',
  'US_WEST_2',
  'AZURE_USGOV_VIRGINIA',
  'AZURE_USGOV_ARIZONA',
  'AZURE_USGOV_TEXAS',
  'GCP_US_ASSURED_WORKLOADS',
  'US_CONUS_ONPREM',
]);

const HIGH_DEDICATED_GOV_REGIONS = new Set([
  'US_GOV_WEST_1',
  'US_GOV_EAST_1',
  'AZURE_USGOV_VIRGINIA',
  'AZURE_USGOV_ARIZONA',
  'AZURE_USGOV_TEXAS',
  'GCP_US_ASSURED_WORKLOADS',
]);

// Prohibited / deprecated cryptographic primitives forbidden under FedRAMP SC-13 / FIPS 140-3
const PROHIBITED_ALGORITHMS = new Set([
  'MD5',
  'SHA1',
  'SHA-1',
  'DES',
  '3DES',
  'TDES',
  'RC4',
  'RSA-1024',
  'TLS-1.0',
  'TLS-1.1',
  'SSL-3.0',
  'BLOWFISH',
]);

// FIPS 140-2 NIST Historical List transition sunset date (September 21, 2026)
const FIPS_140_2_SUNSET_ISO = '2026-09-21T00:00:00.000Z';

// All 20 NIST SP 800-53 Rev. 5 Control Families
const NIST_800_53_FAMILIES = [
  { id: 'AC', name: 'Access Control' },
  { id: 'AT', name: 'Awareness and Training' },
  { id: 'AU', name: 'Audit and Accountability' },
  { id: 'CA', name: 'Assessment, Authorization, and Monitoring' },
  { id: 'CM', name: 'Configuration Management' },
  { id: 'CP', name: 'Contingency Planning' },
  { id: 'IA', name: 'Identification and Authentication' },
  { id: 'IR', name: 'Incident Response' },
  { id: 'MA', name: 'Maintenance' },
  { id: 'MP', name: 'Media Protection' },
  { id: 'PE', name: 'Physical and Environmental Protection' },
  { id: 'PL', name: 'Planning' },
  { id: 'PM', name: 'Program Management' },
  { id: 'PS', name: 'Personnel Security' },
  { id: 'PT', name: 'PII Processing and Transparency' },
  { id: 'RA', name: 'Risk Assessment' },
  { id: 'SA', name: 'System and Services Acquisition' },
  { id: 'SC', name: 'System and Communications Protection' },
  { id: 'SI', name: 'System and Information Integrity' },
  { id: 'SR', name: 'Supply Chain Risk Management' },
];

// Representative canonical FedRAMP Rev. 5 Control Catalog spanning all 20 families + FedRAMP 20x KSIs
// coreAnnual = true designates FedRAMP Annual Core Controls required to be assessed every year
const NIST_800_53_CATALOG = [
  { id: 'AC-2', family: 'AC', title: 'Account Management', baselineMin: 'LOW', coreAnnual: true, ksi: 'KSI-IAM-01', weight: 5 },
  { id: 'AC-3', family: 'AC', title: 'Access Enforcement', baselineMin: 'LOW', coreAnnual: false, ksi: 'KSI-IAM-02', weight: 5 },
  { id: 'AC-6', family: 'AC', title: 'Least Privilege', baselineMin: 'MODERATE', coreAnnual: true, ksi: 'KSI-IAM-03', weight: 5 },
  { id: 'AC-17', family: 'AC', title: 'Remote Access', baselineMin: 'LOW', coreAnnual: false, ksi: 'KSI-CNA-01', weight: 4 },
  { id: 'AT-2', family: 'AT', title: 'Literacy Training and Awareness', baselineMin: 'LOW', coreAnnual: false, ksi: 'KSI-CED-01', weight: 2 },
  { id: 'AU-2', family: 'AU', title: 'Event Logging', baselineMin: 'LOW', coreAnnual: false, ksi: 'KSI-MLA-01', weight: 4 },
  { id: 'AU-6', family: 'AU', title: 'Audit Record Review, Analysis, and Reporting', baselineMin: 'LOW', coreAnnual: true, ksi: 'KSI-MLA-02', weight: 5 },
  { id: 'AU-11', family: 'AU', title: 'Audit Record Retention', baselineMin: 'LOW', coreAnnual: false, ksi: 'KSI-MLA-03', weight: 3 },
  { id: 'CA-2', family: 'CA', title: 'Control Assessments (Annual 3PAO 1/3 Rotation)', baselineMin: 'LOW', coreAnnual: true, ksi: 'KSI-PIY-01', weight: 5 },
  { id: 'CA-5', family: 'CA', title: 'Plan of Action and Milestones (POA&M)', baselineMin: 'LOW', coreAnnual: true, ksi: 'KSI-PIY-02', weight: 5 },
  { id: 'CA-7', family: 'CA', title: 'Continuous Monitoring (ConMon)', baselineMin: 'LOW', coreAnnual: true, ksi: 'KSI-MLA-04', weight: 5 },
  { id: 'CM-2', family: 'CM', title: 'Baseline Configuration', baselineMin: 'LOW', coreAnnual: false, ksi: 'KSI-CMT-01', weight: 4 },
  { id: 'CM-3', family: 'CM', title: 'Configuration Change Control (SCR Policy)', baselineMin: 'MODERATE', coreAnnual: true, ksi: 'KSI-CMT-02', weight: 5 },
  { id: 'CM-8', family: 'CM', title: 'System Component Inventory', baselineMin: 'LOW', coreAnnual: true, ksi: 'KSI-CMT-03', weight: 4 },
  { id: 'CP-9', family: 'CP', title: 'System Backup', baselineMin: 'LOW', coreAnnual: false, ksi: 'KSI-RPL-01', weight: 4 },
  { id: 'CP-10', family: 'CP', title: 'System Recovery and Reconstitution', baselineMin: 'LOW', coreAnnual: false, ksi: 'KSI-RPL-02', weight: 4 },
  { id: 'IA-2(1)', family: 'IA', title: 'Multi-Factor Authentication (Phishing-Resistant MFA)', baselineMin: 'LOW', coreAnnual: true, ksi: 'KSI-IAM-04', weight: 5 },
  { id: 'IA-5', family: 'IA', title: 'Authenticator Management', baselineMin: 'LOW', coreAnnual: false, ksi: 'KSI-IAM-05', weight: 4 },
  { id: 'IR-4', family: 'IR', title: 'Incident Handling', baselineMin: 'LOW', coreAnnual: true, ksi: 'KSI-INR-01', weight: 5 },
  { id: 'IR-6', family: 'IR', title: 'Incident Reporting (CISA / US-CERT 1-Hour)', baselineMin: 'LOW', coreAnnual: true, ksi: 'KSI-INR-02', weight: 5 },
  { id: 'MA-4', family: 'MA', title: 'Nonlocal Maintenance', baselineMin: 'LOW', coreAnnual: false, ksi: 'KSI-CNA-02', weight: 3 },
  { id: 'MP-6', family: 'MP', title: 'Media Sanitization (NIST SP 800-88)', baselineMin: 'LOW', coreAnnual: false, ksi: 'KSI-SVC-01', weight: 3 },
  { id: 'PE-3', family: 'PE', title: 'Physical Access Control (Inherited IaaS)', baselineMin: 'LOW', coreAnnual: false, ksi: 'KSI-CNA-03', weight: 2 },
  { id: 'PL-2', family: 'PL', title: 'System Security and Privacy Plans (SSP)', baselineMin: 'LOW', coreAnnual: true, ksi: 'KSI-PIY-03', weight: 5 },
  { id: 'PM-9', family: 'PM', title: 'Risk Management Strategy', baselineMin: 'LOW', coreAnnual: false, ksi: 'KSI-PIY-04', weight: 3 },
  { id: 'PS-3', family: 'PS', title: 'Personnel Screening (US-Person / Background)', baselineMin: 'LOW', coreAnnual: false, ksi: 'KSI-CED-02', weight: 4 },
  { id: 'PT-2', family: 'PT', title: 'Authority to Process Personally Identifiable Information', baselineMin: 'MODERATE', coreAnnual: false, ksi: 'KSI-SVC-02', weight: 3 },
  { id: 'RA-5', family: 'RA', title: 'Vulnerability Monitoring and Scanning (Monthly ConMon)', baselineMin: 'LOW', coreAnnual: true, ksi: 'KSI-MLA-05', weight: 5 },
  { id: 'SA-10', family: 'SA', title: 'Developer Configuration Management', baselineMin: 'MODERATE', coreAnnual: false, ksi: 'KSI-CMT-04', weight: 4 },
  { id: 'SA-11', family: 'SA', title: 'Developer Testing and Evaluation', baselineMin: 'MODERATE', coreAnnual: false, ksi: 'KSI-CMT-05', weight: 4 },
  { id: 'SC-7', family: 'SC', title: 'Boundary Protection (Zero-Trust / TIC 3.0)', baselineMin: 'LOW', coreAnnual: true, ksi: 'KSI-CNA-04', weight: 5 },
  { id: 'SC-8', family: 'SC', title: 'Transmission Confidentiality and Integrity (TLS 1.3)', baselineMin: 'MODERATE', coreAnnual: true, ksi: 'KSI-SVC-03', weight: 5 },
  { id: 'SC-12', family: 'SC', title: 'Cryptographic Key Establishment and Management', baselineMin: 'LOW', coreAnnual: false, ksi: 'KSI-SVC-04', weight: 4 },
  { id: 'SC-13', family: 'SC', title: 'Cryptographic Protection (FIPS 140-3 Validated Modules)', baselineMin: 'LOW', coreAnnual: true, ksi: 'KSI-SVC-05', weight: 5 },
  { id: 'SC-28', family: 'SC', title: 'Protection of Information at Rest (AES-256-GCM)', baselineMin: 'MODERATE', coreAnnual: true, ksi: 'KSI-SVC-06', weight: 5 },
  { id: 'SI-2', family: 'SI', title: 'Flaw Remediation (30/90/180d & 14d CISA KEV)', baselineMin: 'LOW', coreAnnual: true, ksi: 'KSI-MLA-06', weight: 5 },
  { id: 'SI-3', family: 'SI', title: 'Malicious Code Protection', baselineMin: 'LOW', coreAnnual: true, ksi: 'KSI-SVC-07', weight: 4 },
  { id: 'SI-4', family: 'SI', title: 'System Monitoring (SIEM / EDR)', baselineMin: 'LOW', coreAnnual: true, ksi: 'KSI-MLA-07', weight: 5 },
  { id: 'SR-3', family: 'SR', title: 'Supply Chain Controls and Processes (SBOM)', baselineMin: 'MODERATE', coreAnnual: false, ksi: 'KSI-TPR-01', weight: 4 },
  { id: 'SR-6', family: 'SR', title: 'Supplier Assessments and Reviews', baselineMin: 'HIGH', coreAnnual: false, ksi: 'KSI-TPR-02', weight: 4 },
  { id: 'AC-4(21)', family: 'AC', title: 'Physical or Logical Separation of Information Flows', baselineMin: 'HIGH', coreAnnual: false, ksi: 'KSI-CNA-05', weight: 5 },
  { id: 'SC-7(18)', family: 'SC', title: 'Fail Secure Boundary Enforcement', baselineMin: 'HIGH', coreAnnual: false, ksi: 'KSI-CNA-06', weight: 5 },
];

const CATALOG_BY_ID = new Map(NIST_800_53_CATALOG.map((c) => [c.id, c]));

// Non-waivable statutory mandates under FedRAMP / FISMA / CISA BOD 22-01
const NON_WAIVABLE_RULES = new Set([
  'US_SOVEREIGN_BOUNDARY',
  'CISA_KEV_14D_MANDATE',
  'FIPS_140_CRYPTO_DISABLE',
  '3PAO_INDEPENDENCE',
  'DUAL_CONTROL_SOD',
]);

function validateFedRampPackageId(rawId) {
  const value = String(rawId || '').trim().toUpperCase();
  if (!/^FR\d{9}$/.test(value)) {
    return {
      valid: false,
      normalized: value,
      error: 'FedRAMP Package ID must match FR followed by exactly 9 digits (e.g. FR230481920)',
    };
  }
  if (value === 'FR000000000') {
    return {
      valid: false,
      normalized: value,
      error: 'FedRAMP Package ID cannot be all zeros (FR000000000)',
    };
  }
  return { valid: true, normalized: value, error: null };
}

function validate3paoAccreditation(rawCert) {
  const value = String(rawCert || '').trim().toUpperCase();
  if (!/^(A2LA-\d{4}-\d{2}|3PAO-\d{4})$/.test(value)) {
    return {
      valid: false,
      normalized: value,
      error: '3PAO Accreditation must match A2LA-XXXX-XX or 3PAO-XXXX',
    };
  }
  return { valid: true, normalized: value, error: null };
}

function categorizeFips199({ confidentiality = 'MODERATE', integrity = 'MODERATE', availability = 'MODERATE' } = {}) {
  const c = String(confidentiality || '').trim().toUpperCase();
  const i = String(integrity || '').trim().toUpperCase();
  const a = String(availability || '').trim().toUpperCase();
  if (!IMPACT_ORDER[c] || !IMPACT_ORDER[i] || !IMPACT_ORDER[a]) {
    const err = new Error('FIPS 199 confidentiality, integrity, and availability must be LOW, MODERATE, or HIGH');
    err.status = 400;
    err.code = 'INVALID_FIPS_199_LEVEL';
    throw err;
  }
  const maxVal = Math.max(IMPACT_ORDER[c], IMPACT_ORDER[i], IMPACT_ORDER[a]);
  const highWaterMark = maxVal === 3 ? 'HIGH' : maxVal === 2 ? 'MODERATE' : 'LOW';
  const baselineMeta = FEDRAMP_BASELINES[highWaterMark];
  return {
    confidentiality: c,
    integrity: i,
    availability: a,
    highWaterMark,
    notation: `SC = {(confidentiality, ${c}), (integrity, ${i}), (availability, ${a})}`,
    recommendedBaseline: highWaterMark,
    baselineTotalControls: baselineMeta.totalControls,
    annualAssessMinControls: baselineMeta.annualAssessMinControls,
  };
}

function lintPackageBoundary(pkg) {
  const errors = [];
  const warnings = [];
  const idCheck = validateFedRampPackageId(pkg.fedrampId);
  if (!idCheck.valid) errors.push({ code: 'INVALID_FEDRAMP_ID', message: idCheck.error });

  const baseline = String(pkg.impactLevel || 'MODERATE').toUpperCase();
  if (!FEDRAMP_BASELINES[baseline]) {
    errors.push({ code: 'INVALID_BASELINE', message: `Unsupported FedRAMP baseline "${baseline}"` });
  }

  const regions = Array.isArray(pkg.regions) ? pkg.regions.map((r) => String(r).toUpperCase()) : [];
  if (regions.length === 0) {
    errors.push({ code: 'US_SOVEREIGN_BOUNDARY', message: 'At least one US sovereign cloud region is required' });
  }
  const nonUs = regions.filter((r) => !ALLOWED_US_REGIONS.has(r));
  if (nonUs.length > 0) {
    errors.push({
      code: 'US_SOVEREIGN_BOUNDARY',
      message: `Non-US regions prohibited inside FedRAMP authorization boundary: ${nonUs.join(', ')}`,
    });
  }
  if (baseline === 'HIGH') {
    const nonGov = regions.filter((r) => !HIGH_DEDICATED_GOV_REGIONS.has(r));
    if (nonGov.length > 0) {
      errors.push({
        code: 'FEDRAMP_HIGH_GOVCLOUD_REQUIRED',
        message: `FedRAMP High requires dedicated GovCloud / Assured Workloads regions; non-GovCloud found: ${nonGov.join(', ')}`,
      });
    }
    if (!pkg.usPersonOnly) {
      errors.push({
        code: 'FEDRAMP_HIGH_US_PERSON_REQUIRED',
        message: 'FedRAMP High requires US-Person-only operations (PS-3 / FedRAMP High Boundary)',
      });
    }
  }

  const paoCheck = validate3paoAccreditation(pkg.threePaoAccreditation);
  if (!paoCheck.valid) {
    errors.push({ code: 'INVALID_3PAO_ACCREDITATION', message: paoCheck.error });
  }
  if (
    pkg.csoOrgName &&
    pkg.threePaoOrgName &&
    String(pkg.csoOrgName).trim().toLowerCase() === String(pkg.threePaoOrgName).trim().toLowerCase()
  ) {
    errors.push({
      code: '3PAO_INDEPENDENCE',
      message: '3PAO assessor organization must be independent from the CSO organization',
    });
  }

  if (pkg.fips199) {
    const hwm = categorizeFips199(pkg.fips199);
    const baselineRank = IMPACT_ORDER[FEDRAMP_BASELINES[baseline] ? FEDRAMP_BASELINES[baseline].fipsHighWater : 'LOW'];
    if (IMPACT_ORDER[hwm.highWaterMark] > baselineRank) {
      errors.push({
        code: 'BASELINE_UNDER_CATEGORIZED',
        message: `FIPS 199 High-Water Mark (${hwm.highWaterMark}) exceeds selected baseline (${baseline})`,
      });
    }
  }

  if (pkg.fedramp20xEnabled && !pkg.ksiAutomatedFeedUrl) {
    warnings.push({
      code: 'KSI_AUTOMATED_FEED_RECOMMENDED',
      message: 'FedRAMP 20x packages should configure continuous KSI telemetry feed',
    });
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
  };
}

function getApplicableControls(baseline) {
  const norm = String(baseline || 'MODERATE').toUpperCase();
  const rank = IMPACT_ORDER[FEDRAMP_BASELINES[norm] ? FEDRAMP_BASELINES[norm].fipsHighWater : 'MODERATE'];
  return NIST_800_53_CATALOG.filter((c) => IMPACT_ORDER[c.baselineMin] <= rank);
}

function evaluatePackageControls(pkg, controlStatesMap = {}) {
  const applicable = getApplicableControls(pkg.impactLevel);
  let weightedTotal = 0;
  let weightedMet = 0;
  let implemented = 0;
  let partial = 0;
  let planned = 0;
  let notApplicable = 0;
  let coreTotal = 0;
  let coreAssessedAnnual = 0;
  let ksiTotal = 0;
  let ksiPassing = 0;
  const familyBreakdown = {};
  const nowMs = Date.now();
  const oneYearMs = 365 * 24 * 3600 * 1000;

  const controls = applicable.map((meta) => {
    const rec = controlStatesMap[meta.id] || {};
    const status = String(rec.status || 'IMPLEMENTED').toUpperCase();
    const lastAssessedAt = rec.lastAssessedAt || pkg.lastAnnualAssessmentAt || null;
    const assessedWithinYear = lastAssessedAt ? nowMs - Date.parse(lastAssessedAt) <= oneYearMs : false;
    const ksiAutomatedPass = rec.ksiAutomatedPass !== undefined ? Boolean(rec.ksiAutomatedPass) : status === 'IMPLEMENTED';

    if (!familyBreakdown[meta.family]) {
      familyBreakdown[meta.family] = { family: meta.family, total: 0, implemented: 0, gaps: 0 };
    }
    familyBreakdown[meta.family].total += 1;

    weightedTotal += meta.weight;
    if (status === 'IMPLEMENTED' || status === 'ALTERNATIVE_IMPLEMENTATION') {
      weightedMet += meta.weight;
      implemented += 1;
      familyBreakdown[meta.family].implemented += 1;
    } else if (status === 'PARTIALLY_IMPLEMENTED') {
      weightedMet += Math.floor(meta.weight / 2);
      partial += 1;
      familyBreakdown[meta.family].gaps += 1;
    } else if (status === 'NOT_APPLICABLE') {
      weightedMet += meta.weight;
      notApplicable += 1;
      familyBreakdown[meta.family].implemented += 1;
    } else {
      planned += 1;
      familyBreakdown[meta.family].gaps += 1;
    }

    if (meta.coreAnnual) {
      coreTotal += 1;
      if (assessedWithinYear && (status === 'IMPLEMENTED' || status === 'ALTERNATIVE_IMPLEMENTATION')) {
        coreAssessedAnnual += 1;
      }
    }
    if (meta.ksi) {
      ksiTotal += 1;
      if (ksiAutomatedPass) ksiPassing += 1;
    }

    return {
      ...meta,
      status,
      implementationStatement: rec.implementationStatement || `Implemented via ${pkg.name} standard FedRAMP control plane.`,
      inheritedFrom: rec.inheritedFrom || (meta.family === 'PE' ? 'FedRAMP Authorized IaaS CSP' : null),
      lastAssessedAt,
      assessedWithinYear,
      ksiAutomatedPass,
      updatedBy: rec.updatedBy || 'system',
    };
  });

  const readinessBps = weightedTotal > 0 ? Number((BigInt(weightedMet) * 10000n) / BigInt(weightedTotal)) : 0;
  const coreCoverageBps = coreTotal > 0 ? Number((BigInt(coreAssessedAnnual) * 10000n) / BigInt(coreTotal)) : 10000;
  const ksiPassBps = ksiTotal > 0 ? Number((BigInt(ksiPassing) * 10000n) / BigInt(ksiTotal)) : 10000;
  const baselineInfo = FEDRAMP_BASELINES[String(pkg.impactLevel || 'MODERATE').toUpperCase()] || FEDRAMP_BASELINES.MODERATE;

  return {
    impactLevel: pkg.impactLevel,
    baselineTotalControls: baselineInfo.totalControls,
    annualAssessMinControls: baselineInfo.annualAssessMinControls,
    catalogTrackedControls: applicable.length,
    implemented,
    partial,
    planned,
    notApplicable,
    readinessBps,
    readinessPct: (readinessBps / 100).toFixed(2),
    coreTotal,
    coreAssessedAnnual,
    coreCoverageBps,
    coreCoveragePct: (coreCoverageBps / 100).toFixed(2),
    ksiTotal,
    ksiPassing,
    ksiPassBps,
    ksiPassPct: (ksiPassBps / 100).toFixed(2),
    familyBreakdown: Object.values(familyBreakdown),
    controls,
  };
}

function evaluatePoamSla({ severity, detectedAt, scheduledCompletionDate, isCisaKev = false, nowIso = null }) {
  const sev = String(severity || 'MODERATE').trim().toUpperCase();
  if (!POAM_SLA_DAYS[sev] || sev === 'CISA_KEV') {
    const err = new Error('POA&M severity must be HIGH, MODERATE, or LOW');
    err.status = 400;
    err.code = 'INVALID_POAM_SEVERITY';
    throw err;
  }
  const detectedMs = Date.parse(detectedAt);
  if (!Number.isFinite(detectedMs)) {
    const err = new Error('Valid ISO detectedAt timestamp is required');
    err.status = 400;
    err.code = 'INVALID_DETECTED_DATE';
    throw err;
  }
  const slaDays = isCisaKev ? POAM_SLA_DAYS.CISA_KEV : POAM_SLA_DAYS[sev];
  const statutoryDueMs = detectedMs + slaDays * 24 * 3600 * 1000;
  const statutoryDueDate = new Date(statutoryDueMs).toISOString();
  const scheduledMs = scheduledCompletionDate ? Date.parse(scheduledCompletionDate) : statutoryDueMs;
  if (!Number.isFinite(scheduledMs)) {
    const err = new Error('Valid ISO scheduledCompletionDate is required');
    err.status = 400;
    err.code = 'INVALID_SCHEDULED_DATE';
    throw err;
  }
  const exceedsSlaWindow = scheduledMs > statutoryDueMs;
  const nowMs = nowIso ? Date.parse(nowIso) : Date.now();
  const daysRemaining = Math.ceil((statutoryDueMs - nowMs) / (24 * 3600 * 1000));
  const overdue = nowMs > statutoryDueMs;

  return {
    severity: sev,
    isCisaKev: Boolean(isCisaKev),
    slaDays,
    detectedAt: new Date(detectedMs).toISOString(),
    statutoryDueDate,
    scheduledCompletionDate: new Date(scheduledMs).toISOString(),
    exceedsSlaWindow,
    overdue,
    daysRemaining,
    slaBasis: isCisaKev ? 'CISA BOD 22-01 KEV (14d)' : `FedRAMP ConMon ${sev} (${slaDays}d)`,
  };
}

function evaluateScrImpact(input) {
  const changeType = String(input.changeType || 'ADAPTIVE').trim().toUpperCase();
  const validTypes = new Set(['ADAPTIVE', 'TRANSFORMATIVE_IMPACT', 'NEW_INTERCONNECTION', 'BOUNDARY_EXPANSION', 'CRYPTO_SWAP', 'IMPACT_UPGRADE']);
  if (!validTypes.has(changeType)) {
    const err = new Error(`Unsupported SCR changeType "${changeType}"`);
    err.status = 400;
    err.code = 'INVALID_SCR_TYPE';
    throw err;
  }
  let riskScore = 10;
  const triggers = [];
  if (changeType !== 'ADAPTIVE') {
    riskScore += 30;
    triggers.push(`Change classification: ${changeType}`);
  }
  if (input.expandsBoundary) {
    riskScore += 25;
    triggers.push('Expands FedRAMP Authorization Boundary');
  }
  if (input.addsInterconnection) {
    riskScore += 20;
    triggers.push('Adds external system interconnection (ISA/MOU required)');
  }
  if (input.modifiesCrypto) {
    riskScore += 20;
    triggers.push('Modifies FIPS 140-3 cryptographic module (SC-13)');
  }
  if (input.affectsAuthN) {
    riskScore += 15;
    triggers.push('Modifies phishing-resistant MFA / IAM plane (IA-2(1))');
  }
  if (input.changesImpactLevel) {
    riskScore += 30;
    triggers.push('Alters FIPS 199 confidentiality/integrity/availability impact level');
  }
  riskScore = Math.min(100, riskScore);
  const requiresAoPreApproval =
    changeType !== 'ADAPTIVE' ||
    Boolean(input.expandsBoundary) ||
    Boolean(input.addsInterconnection) ||
    Boolean(input.modifiesCrypto) ||
    Boolean(input.changesImpactLevel) ||
    riskScore >= 40;
  const requires3paoSia = riskScore >= 50 || Boolean(input.expandsBoundary) || Boolean(input.changesImpactLevel);

  return {
    changeType,
    siaRiskScore: riskScore,
    riskTier: riskScore >= 70 ? 'HIGH' : riskScore >= 40 ? 'MODERATE' : 'LOW',
    requiresAoPreApproval,
    requires3paoSia,
    triggers,
  };
}

function evaluateFipsModule(input, nowIso = null) {
  const cmvpNumber = String(input.cmvpNumber || '').trim().toUpperCase();
  const standard = String(input.standard || 'FIPS_140_3').trim().toUpperCase();
  const securityLevel = Number(input.securityLevel || 1);
  const algorithms = Array.isArray(input.algorithms) ? input.algorithms.map((a) => String(a).trim().toUpperCase()) : [];
  const fipsModeEnforced = Boolean(input.fipsModeEnforced);
  const errors = [];
  const warnings = [];

  if (!/^(#?\d{4,5}|CMVP-\d{4,5})$/.test(cmvpNumber)) {
    errors.push({ code: 'INVALID_CMVP_CERT', message: 'CMVP certificate must match #XXXX, #XXXXX, or CMVP-XXXX' });
  }
  if (standard !== 'FIPS_140_3' && standard !== 'FIPS_140_2') {
    errors.push({ code: 'INVALID_FIPS_STANDARD', message: 'Standard must be FIPS_140_3 or FIPS_140_2' });
  }
  if (!Number.isInteger(securityLevel) || securityLevel < 1 || securityLevel > 4) {
    errors.push({ code: 'INVALID_SECURITY_LEVEL', message: 'FIPS 140 security level must be an integer 1..4' });
  }
  if (!fipsModeEnforced) {
    errors.push({ code: 'FIPS_MODE_DISABLED', message: 'Kernel/runtime FIPS validated operating mode must be enforced (SC-13)' });
  }
  const prohibitedUsed = algorithms.filter((a) => PROHIBITED_ALGORITHMS.has(a));
  if (prohibitedUsed.length > 0) {
    errors.push({
      code: 'PROHIBITED_CRYPTO_ALGORITHM',
      message: `Deprecated/non-FIPS algorithms prohibited: ${prohibitedUsed.join(', ')}`,
    });
  }

  const nowMs = nowIso ? Date.parse(nowIso) : Date.now();
  const sunsetMs = Date.parse(FIPS_140_2_SUNSET_ISO);
  if (standard === 'FIPS_140_2') {
    if (nowMs >= sunsetMs && !input.cmvpTransitionMipId) {
      errors.push({
        code: 'FIPS_140_2_SUNSET_EXPIRED',
        message: 'FIPS 140-2 moved to NIST Historical List (2026-09-21); upgrade to FIPS 140-3 or provide active CMVP MIP/IUT ID',
      });
    } else {
      warnings.push({
        code: 'FIPS_140_2_TRANSITION_WARNING',
        message: 'FIPS 140-2 module covered by CMVP transition MIP; migrate to FIPS 140-3 promptly',
      });
    }
  }

  if (input.validUntil && Number.isFinite(Date.parse(input.validUntil)) && nowMs > Date.parse(input.validUntil)) {
    errors.push({
      code: 'CMVP_CERT_EXPIRED',
      message: `CMVP certificate expired on ${input.validUntil}`,
    });
  }

  return {
    cmvpNumber,
    standard,
    securityLevel,
    fipsModeEnforced,
    algorithms,
    prohibitedUsed,
    compliant: errors.length === 0,
    errors,
    warnings,
  };
}

function evaluateMonthlyScanHealth(scans, nowIso = null) {
  const nowMs = nowIso ? Date.parse(nowIso) : Date.now();
  const thirtyDaysMs = 30 * 24 * 3600 * 1000;
  const requiredTypes = ['OS_INFRA', 'WEB_APP_DAST', 'CONTAINER_IMAGE', 'DATABASE'];
  const latestByType = {};
  for (const s of scans) {
    const t = String(s.scanType || '').toUpperCase();
    if (!latestByType[t] || Date.parse(s.scannedAt) > Date.parse(latestByType[t].scannedAt)) {
      latestByType[t] = s;
    }
  }

  const missingTypes = [];
  const staleTypes = [];
  const lowCoverageTypes = [];
  let sumCoverageBps = 0;
  let counted = 0;

  for (const reqType of requiredTypes) {
    const latest = latestByType[reqType];
    if (!latest) {
      missingTypes.push(reqType);
      continue;
    }
    const ageMs = nowMs - Date.parse(latest.scannedAt);
    if (ageMs > thirtyDaysMs) {
      staleTypes.push(reqType);
    }
    const covBps = Number(latest.assetCoverageBps || 0);
    sumCoverageBps += covBps;
    counted += 1;
    if (covBps < 9500) {
      lowCoverageTypes.push({ scanType: reqType, assetCoverageBps: covBps });
    }
  }

  const averageCoverageBps = counted > 0 ? Math.floor(sumCoverageBps / counted) : 0;
  const healthy = missingTypes.length === 0 && staleTypes.length === 0 && lowCoverageTypes.length === 0;

  return {
    healthy,
    requiredTypes,
    missingTypes,
    staleTypes,
    lowCoverageTypes,
    averageCoverageBps,
    averageCoveragePct: (averageCoverageBps / 100).toFixed(2),
    latestByType,
  };
}

function compileOscalConMonJson(pkg, controlEval, poams, deviations, scans, cryptoModules) {
  const docUuid = `urn:uuid:${sha256Hex(`${pkg.id}:${pkg.fedrampId}:oscal-conmon`).slice(0, 32)}`;
  const nowIso = new Date().toISOString();
  const payload = {
    'plan-of-action-and-milestones': {
      uuid: docUuid,
      metadata: {
        title: `${pkg.name} (${pkg.fedrampId}) — FedRAMP Rev. 5 / 20x Monthly ConMon & POA&M`,
        'last-modified': nowIso,
        version: pkg.conmonVersion || '2026.12',
        'oscal-version': '1.1.2',
        props: [
          { name: 'fedramp-package-id', value: pkg.fedrampId },
          { name: 'fedramp-impact-level', value: pkg.impactLevel },
          { name: 'fedramp-authorization-type', value: pkg.authorizationType || 'AGENCY_ATO' },
          { name: 'fedramp-20x-ksi-enabled', value: String(Boolean(pkg.fedramp20xEnabled)) },
          { name: 'fips-199-notation', value: categorizeFips199(pkg.fips199 || {}).notation },
        ],
        parties: [
          { uuid: 'cso-party', type: 'organization', name: pkg.csoOrgName },
          { uuid: '3pao-party', type: 'organization', name: pkg.threePaoOrgName, props: [{ name: 'accreditation', value: pkg.threePaoAccreditation }] },
          { uuid: 'agency-ao-party', type: 'organization', name: pkg.sponsoringAgency || pkg.agencyCode },
        ],
      },
      'local-definitions': {
        components: cryptoModules.map((m) => ({
          uuid: m.id,
          type: 'software',
          title: m.moduleName,
          description: `${m.standard} Level ${m.securityLevel} (${m.cmvpNumber})`,
          props: [
            { name: 'cmvp-certificate', value: m.cmvpNumber },
            { name: 'fips-standard', value: m.standard },
            { name: 'fips-mode-enforced', value: String(Boolean(m.fipsModeEnforced)) },
            { name: 'compliant', value: String(Boolean(m.compliant)) },
          ],
        })),
      },
      observations: scans.map((s) => ({
        uuid: s.id,
        title: `${s.scanType} Monthly ConMon Scan (${s.scannerTool})`,
        collected: s.scannedAt,
        props: [
          { name: 'scan-type', value: s.scanType },
          { name: 'asset-coverage-bps', value: String(s.assetCoverageBps) },
          { name: 'high-findings', value: String(s.highFindings || 0) },
          { name: 'moderate-findings', value: String(s.moderateFindings || 0) },
          { name: 'low-findings', value: String(s.lowFindings || 0) },
        ],
      })),
      risks: poams.map((p) => {
        const dr = deviations.find((d) => d.poamId === p.id && d.status === 'APPROVED');
        return {
          uuid: p.id,
          title: p.title,
          description: p.weaknessDescription,
          status: p.status === 'CLOSED' ? 'closed' : dr ? 'deviation-approved' : 'open',
          props: [
            { name: 'control-id', value: p.controlId },
            { name: 'severity', value: p.severity },
            { name: 'is-cisa-kev', value: String(Boolean(p.isCisaKev)) },
            { name: 'statutory-due-date', value: p.statutoryDueDate },
            { name: 'remediation-budget-cents', value: String(p.remediationBudgetCents || '0') },
          ],
        };
      }),
      'fedramp-20x-ksi-summary': {
        readinessPct: controlEval.readinessPct,
        coreAnnualCoveragePct: controlEval.coreCoveragePct,
        ksiAutomatedPassPct: controlEval.ksiPassPct,
        baselineTotalControls: controlEval.baselineTotalControls,
      },
    },
  };
  return {
    oscalVersion: '1.1.2',
    sha256: sha256Hex(canonicalStringify(payload)),
    document: payload,
  };
}

module.exports = {
  FEDRAMP_BASELINES,
  IMPACT_ORDER,
  POAM_SLA_DAYS,
  ALLOWED_US_REGIONS,
  HIGH_DEDICATED_GOV_REGIONS,
  PROHIBITED_ALGORITHMS,
  FIPS_140_2_SUNSET_ISO,
  NIST_800_53_FAMILIES,
  NIST_800_53_CATALOG,
  CATALOG_BY_ID,
  NON_WAIVABLE_RULES,
  validateFedRampPackageId,
  validate3paoAccreditation,
  categorizeFips199,
  lintPackageBoundary,
  getApplicableControls,
  evaluatePackageControls,
  evaluatePoamSla,
  evaluateScrImpact,
  evaluateFipsModule,
  evaluateMonthlyScanHealth,
  compileOscalConMonJson,
};
