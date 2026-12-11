'use strict';

// =============================================================================
// GxPForge — Authentic FDA 21 CFR Part 11, EU GMP Annex 11 & GAMP 5 (2nd Ed.)
// Computer Software Assurance (CSA) Domain Engine
// =============================================================================

const GXP_DOMAINS = new Set(['GMP', 'GCP', 'GLP', 'GVP', 'GDP', 'NON_GXP']);

const GAMP_CATEGORIES = {
  CAT_1: {
    code: 'CAT_1',
    name: 'Category 1 — Infrastructure Software',
    examples: 'OS, database engines, cloud hypervisors, middleware, network layers',
    defaultProtocols: ['IQ'],
    supplierAuditRequired: false,
    periodicReviewDays: 1095,
  },
  CAT_3: {
    code: 'CAT_3',
    name: 'Category 3 — Non-Configured COTS Product',
    examples: 'Standard off-the-shelf software used out-of-the-box without workflow customization',
    defaultProtocols: ['IQ', 'OQ'],
    supplierAuditRequired: true,
    periodicReviewDays: 730,
  },
  CAT_4: {
    code: 'CAT_4',
    name: 'Category 4 — Configured Software Product',
    examples: 'LIMS, QMS, ERP, EDC, eTMF, MES configured with user-defined workflows and rules',
    defaultProtocols: ['IQ', 'OQ', 'PQ'],
    supplierAuditRequired: true,
    periodicReviewDays: 365,
  },
  CAT_5: {
    code: 'CAT_5',
    name: 'Category 5 — Custom Application / Bespoke Code / AI-ML',
    examples: 'Custom-developed clinical/manufacturing applications, custom scripts, GxP ML pipelines',
    defaultProtocols: ['IQ', 'OQ', 'PQ'],
    supplierAuditRequired: false,
    periodicReviewDays: 365,
  },
};

const EU_EEA_CODES = new Set([
  'AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR', 'DE', 'GR', 'HU', 'IE', 'IT',
  'LV', 'LT', 'LU', 'MT', 'NL', 'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE', 'IS', 'LI', 'NO', 'CH', 'GB',
]);

const SIGNATURE_MEANINGS = new Set([
  'AUTHORED',
  'REVIEWED',
  'QA_APPROVED',
  'RELEASED_FOR_GXP_USE',
  'CAPA_EFFECTIVENESS_VERIFIED',
  'CHANGE_APPROVED',
  'PERIODIC_REVIEW_CERTIFIED',
  'SUPPLIER_QUALIFIED',
  'WAIVER_APPROVED',
]);

const NON_WAIVABLE_CONTROLS = new Set([
  'CFR11-10A',
  'CFR11-10E',
  'CFR11-50',
  'CFR11-70',
  'CFR11-200',
  'ANNEX11-11',
  'ALCOA-PLUS-INTEGRITY',
]);

const GXP_CONTROL_CATALOG = [
  // 21 CFR Part 11 Subpart B — Electronic Records
  {
    code: 'CFR11-10A',
    regulation: '21 CFR §11.10(a) / EU Annex 11 §4',
    domain: 'VALIDATION',
    title: 'Validation of Systems for Accuracy, Reliability & Consistent Intended Performance',
    mandatory: true,
    alcoaPillar: 'ACCURATE',
  },
  {
    code: 'CFR11-10B',
    regulation: '21 CFR §11.10(b) / EU Annex 11 §8',
    domain: 'ELECTRONIC_RECORDS',
    title: 'Accurate and Complete Copies of Electronic Records in Human-Readable & Electronic Form',
    mandatory: true,
    alcoaPillar: 'COMPLETE',
  },
  {
    code: 'CFR11-10C',
    regulation: '21 CFR §11.10(c) / EU Annex 11 §17',
    domain: 'RETENTION',
    title: 'Protection & 10-Year Archival Retention Enabling Accurate Ready Retrieval',
    mandatory: true,
    alcoaPillar: 'ENDURING',
  },
  {
    code: 'CFR11-10D',
    regulation: '21 CFR §11.10(d) / EU Annex 11 §12',
    domain: 'ACCESS_CONTROL',
    title: 'Limiting System Access to Authorized Individuals (Unique RBAC Identities)',
    mandatory: true,
    alcoaPillar: 'ATTRIBUTABLE',
  },
  {
    code: 'CFR11-10E',
    regulation: '21 CFR §11.10(e) / EU Annex 11 §9',
    domain: 'AUDIT_TRAIL',
    title: 'Secure, Computer-Generated, Time-Stamped Audit Trails Independent of Operator',
    mandatory: true,
    alcoaPillar: 'CONTEMPORANEOUS',
  },
  {
    code: 'CFR11-10F',
    regulation: '21 CFR §11.10(f)',
    domain: 'WORKFLOW_CHECKS',
    title: 'Operational System Checks Enforcing Permitted Sequencing of Steps and Events',
    mandatory: true,
    alcoaPillar: 'CONSISTENT',
  },
  {
    code: 'CFR11-10G',
    regulation: '21 CFR §11.10(g)',
    domain: 'AUTHORITY_CHECKS',
    title: 'Authority Checks Ensuring Only Authorized Persons Sign, Alter, or Access Records',
    mandatory: true,
    alcoaPillar: 'ATTRIBUTABLE',
  },
  {
    code: 'CFR11-10H',
    regulation: '21 CFR §11.10(h)',
    domain: 'DEVICE_CHECKS',
    title: 'Device Checks Validating Data Input Source / Instrument Terminal Authenticity',
    mandatory: false,
    alcoaPillar: 'ORIGINAL',
  },
  {
    code: 'CFR11-10I',
    regulation: '21 CFR §11.10(i) / EU Annex 11 §2',
    domain: 'TRAINING',
    title: 'Personnel Education, Training & Experience Qualification Prior to GxP Access',
    mandatory: true,
    alcoaPillar: 'ATTRIBUTABLE',
  },
  {
    code: 'CFR11-10J',
    regulation: '21 CFR §11.10(j)',
    domain: 'GOVERNANCE',
    title: 'Written Accountability Policies Holding Individuals Responsible for E-Signed Actions',
    mandatory: true,
    alcoaPillar: 'ATTRIBUTABLE',
  },
  {
    code: 'CFR11-10K',
    regulation: '21 CFR §11.10(k)',
    domain: 'DOC_CONTROL',
    title: 'System Documentation Distribution, Access & Revision Control Maintenance',
    mandatory: true,
    alcoaPillar: 'AVAILABLE',
  },
  {
    code: 'CFR11-30',
    regulation: '21 CFR §11.30',
    domain: 'OPEN_SYSTEMS',
    title: 'Open Systems Controls (TLS 1.3, AES-256-GCM Encryption & Ed25519 Digital Signatures)',
    mandatory: true,
    alcoaPillar: 'ORIGINAL',
  },
  // 21 CFR Part 11 Subpart C — Electronic Signatures
  {
    code: 'CFR11-50',
    regulation: '21 CFR §11.50 / EU Annex 11 §14',
    domain: 'ESIGNATURE',
    title: 'Signature Manifestation: Printed Name, UTC Date/Time & Meaning Bound to Record',
    mandatory: true,
    alcoaPillar: 'ATTRIBUTABLE',
  },
  {
    code: 'CFR11-70',
    regulation: '21 CFR §11.70',
    domain: 'ESIGNATURE',
    title: 'Cryptographic Signature/Record Linking Preventing Excision, Copy, or Transfer',
    mandatory: true,
    alcoaPillar: 'ORIGINAL',
  },
  {
    code: 'CFR11-100',
    regulation: '21 CFR §11.100',
    domain: 'ESIGNATURE',
    title: 'Unique Individual Electronic Signatures & Non-Reassignment + FDA Letter of Certification',
    mandatory: true,
    alcoaPillar: 'ATTRIBUTABLE',
  },
  {
    code: 'CFR11-200',
    regulation: '21 CFR §11.200(a)',
    domain: 'ESIGNATURE',
    title: 'Two Distinct Identification Components (ID + E-Sign PIN) & Session Re-Authentication',
    mandatory: true,
    alcoaPillar: 'ATTRIBUTABLE',
  },
  {
    code: 'CFR11-300',
    regulation: '21 CFR §11.300',
    domain: 'ACCESS_CONTROL',
    title: 'Identification Code / Password Controls, Compromised Token Revocation & Lockout',
    mandatory: true,
    alcoaPillar: 'AVAILABLE',
  },
  // EU GMP Annex 11 & GAMP 5 (2nd Ed.) / CSA
  {
    code: 'ANNEX11-3',
    regulation: 'EU GMP Annex 11 §3 / GAMP 5',
    domain: 'SUPPLIER_MGMT',
    title: 'Supplier Quality Assessment, Formal SLA & Third-Party Qualification Audit',
    mandatory: true,
    alcoaPillar: 'CONSISTENT',
  },
  {
    code: 'ANNEX11-7',
    regulation: 'EU GMP Annex 11 §7',
    domain: 'BACKUP_RESTORE',
    title: 'Regular Backups, Integrity Checks & Periodic Restore Verification Drills',
    mandatory: true,
    alcoaPillar: 'AVAILABLE',
  },
  {
    code: 'ANNEX11-9-REV',
    regulation: 'EU GMP Annex 11 §9',
    domain: 'AUDIT_TRAIL',
    title: 'Scheduled QA Review of Audit Trails for Critical GxP Data Changes & Deletions',
    mandatory: true,
    alcoaPillar: 'CONTEMPORANEOUS',
  },
  {
    code: 'ANNEX11-10',
    regulation: 'EU GMP Annex 11 §10',
    domain: 'CHANGE_CONTROL',
    title: 'Formal Change & Configuration Management with GxP Impact & Regression Assessment',
    mandatory: true,
    alcoaPillar: 'CONSISTENT',
  },
  {
    code: 'ANNEX11-11',
    regulation: 'EU GMP Annex 11 §11',
    domain: 'PERIODIC_REVIEW',
    title: 'Periodic Evaluation Confirming Validated State, Deviation Trends & Access Reviews',
    mandatory: true,
    alcoaPillar: 'CONSISTENT',
  },
  {
    code: 'ANNEX11-13',
    regulation: 'EU GMP Annex 11 §13',
    domain: 'DEVIATION_CAPA',
    title: 'Incident & Deviation Reporting, Root Cause Analysis & CAPA Effectiveness Verification',
    mandatory: true,
    alcoaPillar: 'ACCURATE',
  },
  {
    code: 'ALCOA-PLUS-INTEGRITY',
    regulation: 'FDA Data Integrity Guidance / WHO / MHRA ALCOA+',
    domain: 'DATA_INTEGRITY',
    title: 'ALCOA+ Data Governance (Attributable, Legible, Contemporaneous, Original, Accurate + CCEA)',
    mandatory: true,
    alcoaPillar: 'LEGIBLE',
  },
];

function validateFeiNumber(raw) {
  const digits = String(raw || '').replace(/[\s-]/g, '');
  if (!/^\d{7,10}$/.test(digits)) {
    return {
      valid: false,
      normalized: digits,
      code: 'INVALID_FEI_FORMAT',
      error: 'FDA FEI (Firm Establishment Identifier) must be 7 to 10 numeric digits',
    };
  }
  if (/^(\d)\1+$/.test(digits)) {
    return {
      valid: false,
      normalized: digits,
      code: 'INVALID_FEI_REPEATING',
      error: 'FDA FEI cannot consist of repeating identical digits',
    };
  }
  return { valid: true, normalized: digits, length: digits.length };
}

function validateDunsNumber(raw) {
  const digits = String(raw || '').replace(/[\s-]/g, '');
  if (!/^\d{9}$/.test(digits)) {
    return {
      valid: false,
      normalized: digits,
      code: 'INVALID_DUNS_FORMAT',
      error: 'D-U-N-S Number must be exactly 9 numeric digits',
    };
  }
  if (/^(\d)\1+$/.test(digits)) {
    return {
      valid: false,
      normalized: digits,
      code: 'INVALID_DUNS_REPEATING',
      error: 'D-U-N-S Number cannot consist of repeating identical digits',
    };
  }
  const formatted = `${digits.slice(0, 2)}-${digits.slice(2, 5)}-${digits.slice(5, 9)}`;
  return { valid: true, normalized: digits, formatted };
}

function validateEudraSiteId(raw) {
  const cleaned = String(raw || '').trim().toUpperCase();
  const match = cleaned.match(/^EU-([A-Z]{2})-([A-Z0-9]{4,12})$/);
  if (!match) {
    return {
      valid: false,
      normalized: cleaned,
      code: 'INVALID_EUDRA_SITE_FORMAT',
      error: 'EU EudraGMDP / EMA Site ID must match EU-<CC>-<4..12 ALNUM> (e.g., EU-DE-GMP4821)',
    };
  }
  if (!EU_EEA_CODES.has(match[1])) {
    return {
      valid: false,
      normalized: cleaned,
      code: 'INVALID_EU_MEMBER_STATE',
      error: `Country code "${match[1]}" is not a recognized EU/EEA/CH/UK regulatory authority code`,
    };
  }
  return { valid: true, normalized: cleaned, countryCode: match[1], siteSerial: match[2] };
}

function scanForUnblindedSubjectPhi(text) {
  const str = String(text || '');
  const findings = [];

  // Raw US SSN
  const ssnMatches = str.match(/\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g);
  if (ssnMatches) {
    findings.push({ type: 'RAW_SUBJECT_SSN', count: ssnMatches.length });
  }

  // Raw Clinical Subject MRN
  const mrnMatches = str.match(/\b(?:MRN|PATIENT_ID|SUBJECT_MRN)\s*[:#=-]\s*\d{6,10}\b/gi);
  if (mrnMatches) {
    findings.push({ type: 'RAW_PATIENT_MRN', count: mrnMatches.length });
  }

  // Unblinded clinical treatment randomization assignment leak
  const unblindMatches = str.match(/\b(?:UNBLINDED_ARM|RANDOMIZATION_CODE|TREATMENT_ARM_UNBLINDED)\s*[:=]\s*(?:PLACEBO|ACTIVE|DRUG_A|DRUG_B|HIGH_DOSE)\b/gi);
  if (unblindMatches) {
    findings.push({ type: 'UNBLINDED_TRIAL_ARM_LEAK', count: unblindMatches.length });
  }

  // Raw Subject Full Name + DOB marker
  const dobNameMatches = str.match(/\bSUBJECT_NAME\s*[:=]\s*[A-Z][a-z]+\s+[A-Z][a-z]+.*?\bDOB\s*[:=]\s*\d{4}-\d{2}-\d{2}\b/gi);
  if (dobNameMatches) {
    findings.push({ type: 'RAW_SUBJECT_NAME_DOB', count: dobNameMatches.length });
  }

  return {
    phiSafe: findings.length === 0,
    findings,
  };
}

function assertSubjectPhiSafe(text, fieldName = 'payload') {
  const scan = scanForUnblindedSubjectPhi(text);
  if (!scan.phiSafe) {
    const err = new Error(
      `Unredacted Clinical Subject PHI or Unblinded Trial Arm detected in ${fieldName} (21 CFR Part 11 / ICH GCP Blinding Guard)`
    );
    err.status = 400;
    err.code = 'UNBLINDED_PHI_BLOCKED';
    err.details = scan.findings;
    throw err;
  }
  return scan;
}

function classifyGampAndCsa(input = {}) {
  const gxpDomain = String(input.gxpDomain || 'GMP').trim().toUpperCase();
  if (!GXP_DOMAINS.has(gxpDomain)) {
    const err = new Error(`Unsupported GxP domain "${gxpDomain}"`);
    err.status = 400;
    err.code = 'INVALID_GXP_DOMAIN';
    throw err;
  }

  const gampCategory = String(input.gampCategory || 'CAT_4').trim().toUpperCase();
  const catMeta = GAMP_CATEGORIES[gampCategory];
  if (!catMeta) {
    const err = new Error(`Unsupported GAMP 5 category "${gampCategory}" (must be CAT_1, CAT_3, CAT_4, or CAT_5)`);
    err.status = 400;
    err.code = 'INVALID_GAMP_CATEGORY';
    throw err;
  }

  const directPatientSafetyImpact = Boolean(input.directPatientSafetyImpact);
  const directProductQualityImpact = Boolean(input.directProductQualityImpact);
  const electronicRecordsPart11 = input.electronicRecordsPart11 !== false;
  const electronicSignaturesPart11 = Boolean(input.electronicSignaturesPart11);
  const cloudSaasVendor = Boolean(input.cloudSaasVendor);

  let processRisk = 'LOW';
  if (gxpDomain === 'NON_GXP') {
    processRisk = 'NON_GXP';
  } else if (directPatientSafetyImpact || directProductQualityImpact) {
    processRisk = 'DIRECT_HIGH';
  } else if (electronicRecordsPart11 || electronicSignaturesPart11) {
    processRisk = 'INDIRECT_MEDIUM';
  } else {
    processRisk = 'LOW';
  }

  // FDA Computer Software Assurance (CSA) Assurance Rigor Matrix
  let csaAssuranceRigor = 'UNSCRIPTED_ADHOC_EXPLORATORY';
  let requiredProtocols = ['IQ'];
  let periodicReviewDays = catMeta.periodicReviewDays;

  if (gxpDomain === 'NON_GXP') {
    csaAssuranceRigor = 'NO_GXP_VALIDATION_REQUIRED';
    requiredProtocols = [];
    periodicReviewDays = 1095;
  } else if (gampCategory === 'CAT_1') {
    csaAssuranceRigor = 'VENDOR_LEVERAGED_IQ';
    requiredProtocols = ['IQ'];
    periodicReviewDays = 1095;
  } else if (processRisk === 'DIRECT_HIGH' && (gampCategory === 'CAT_4' || gampCategory === 'CAT_5')) {
    csaAssuranceRigor = 'RIGOROUS_SCRIPTED';
    requiredProtocols = ['IQ', 'OQ', 'PQ'];
    periodicReviewDays = 365;
  } else if (processRisk === 'DIRECT_HIGH' && gampCategory === 'CAT_3') {
    csaAssuranceRigor = 'LIMITED_SCRIPTED';
    requiredProtocols = ['IQ', 'OQ'];
    periodicReviewDays = 365;
  } else if (processRisk === 'INDIRECT_MEDIUM' && gampCategory === 'CAT_5') {
    csaAssuranceRigor = 'LIMITED_SCRIPTED';
    requiredProtocols = ['IQ', 'OQ', 'PQ'];
    periodicReviewDays = 730;
  } else if (processRisk === 'INDIRECT_MEDIUM' && gampCategory === 'CAT_4') {
    csaAssuranceRigor = 'LIMITED_SCRIPTED';
    requiredProtocols = ['IQ', 'OQ'];
    periodicReviewDays = 730;
  } else {
    csaAssuranceRigor = 'UNSCRIPTED_ADHOC_EXPLORATORY';
    requiredProtocols = ['CSA_UNSCRIPTED'];
    periodicReviewDays = 730;
  }

  const supplierAuditRequired = gxpDomain !== 'NON_GXP' && (cloudSaasVendor || catMeta.supplierAuditRequired);
  const part11Applicable = gxpDomain !== 'NON_GXP' && (electronicRecordsPart11 || electronicSignaturesPart11);
  const annex11Applicable = gxpDomain !== 'NON_GXP';

  return {
    gxpDomain,
    gampCategory,
    gampCategoryName: catMeta.name,
    processRisk,
    csaAssuranceRigor,
    requiredProtocols,
    periodicReviewDays,
    supplierAuditRequired,
    part11Applicable,
    annex11Applicable,
    electronicRecordsPart11,
    electronicSignaturesPart11,
    directPatientSafetyImpact,
    directProductQualityImpact,
    cloudSaasVendor,
    requiresScriptedEvidence: csaAssuranceRigor === 'RIGOROUS_SCRIPTED' || csaAssuranceRigor === 'LIMITED_SCRIPTED',
  };
}

function evaluateProtocolExecution(protocol) {
  const cases = Array.isArray(protocol.testCases) ? protocol.testCases : [];
  const total = cases.length;
  let passed = 0;
  let failed = 0;
  let blocked = 0;
  let notRun = 0;
  const failedCaseIds = [];
  const ursCovered = new Set();

  for (const tc of cases) {
    const st = String(tc.stepStatus || 'NOT_RUN').toUpperCase();
    if (st === 'PASS') {
      passed += 1;
      if (tc.ursId) ursCovered.add(String(tc.ursId));
    } else if (st === 'FAIL') {
      failed += 1;
      failedCaseIds.push(tc.tcId);
    } else if (st === 'BLOCKED') {
      blocked += 1;
      failedCaseIds.push(tc.tcId);
    } else {
      notRun += 1;
    }
  }

  const passRateBps = total > 0 ? Math.round((passed * 10000) / total) : 0;
  let executionStatus = 'DRAFT';
  if (total === 0) {
    executionStatus = 'DRAFT';
  } else if (failed > 0 || blocked > 0) {
    executionStatus = 'FAILED_DEVIATION_REQUIRED';
  } else if (notRun > 0) {
    executionStatus = 'IN_EXECUTION';
  } else {
    executionStatus = 'EXECUTED_PASS';
  }

  return {
    totalCases: total,
    passedCases: passed,
    failedCases: failed,
    blockedCases: blocked,
    notRunCases: notRun,
    passRateBps,
    passRatePct: (passRateBps / 100).toFixed(2),
    failedCaseIds,
    ursCoveredCount: ursCovered.size,
    ursCovered: Array.from(ursCovered).sort(),
    executionStatus,
  };
}

function computeCapaSlaDays(severity) {
  const sev = String(severity || 'MAJOR').toUpperCase();
  if (sev === 'CRITICAL') return 15;
  if (sev === 'MAJOR') return 30;
  return 60;
}

function computeRegulatoryExposureCents(input = {}) {
  // Exact BigInt integer-cent FDA Form 483 / Warning Letter / Clinical Delay / Batch Hold exposure
  const openCriticalCapas = BigInt(Math.max(0, Number(input.openCriticalCapas || 0)));
  const openMajorCapas = BigInt(Math.max(0, Number(input.openMajorCapas || 0)));
  const overdueControls = BigInt(Math.max(0, Number(input.overdueControls || 0)));
  const unapprovedProtocols = BigInt(Math.max(0, Number(input.unapprovedProtocols || 0)));
  const clinicalDelayDays = BigInt(Math.max(0, Number(input.clinicalDelayDays || 0)));
  const dailyClinicalBurnCents = BigInt(Math.max(0, Number(input.dailyClinicalBurnCents || 4000000))); // $40,000/day default biotech Phase II/III burn
  const quarantinedBatches = BigInt(Math.max(0, Number(input.quarantinedBatches || 0)));
  const batchValueCents = BigInt(Math.max(0, Number(input.batchValueCents || 25000000))); // $250,000/batch default

  // Form 483 / Warning Letter remediation consultant + revalidation cost benchmarks (in cents)
  const criticalCapaRemediationCents = openCriticalCapas * 15000000n; // $150,000 per critical CAPA
  const majorCapaRemediationCents = openMajorCapas * 4500000n;       // $45,000 per major CAPA
  const controlGapCents = overdueControls * 1250000n;                 // $12,500 per Part 11/Annex 11 control gap
  const protocolGapCents = unapprovedProtocols * 2500000n;            // $25,000 per unapproved IQ/OQ/PQ protocol
  const clinicalDelayExposureCents = clinicalDelayDays * dailyClinicalBurnCents;
  const batchHoldExposureCents = quarantinedBatches * batchValueCents;

  const totalExposureCents =
    criticalCapaRemediationCents +
    majorCapaRemediationCents +
    controlGapCents +
    protocolGapCents +
    clinicalDelayExposureCents +
    batchHoldExposureCents;

  return {
    criticalCapaRemediationCents: criticalCapaRemediationCents.toString(),
    majorCapaRemediationCents: majorCapaRemediationCents.toString(),
    controlGapCents: controlGapCents.toString(),
    protocolGapCents: protocolGapCents.toString(),
    clinicalDelayExposureCents: clinicalDelayExposureCents.toString(),
    batchHoldExposureCents: batchHoldExposureCents.toString(),
    totalExposureCents: totalExposureCents.toString(),
    totalExposureUsd: formatCentsUsd(totalExposureCents),
  };
}

function formatCentsUsd(centsBigInt) {
  const v = BigInt(centsBigInt);
  const neg = v < 0n;
  const abs = neg ? -v : v;
  const dollars = abs / 100n;
  const cents = abs % 100n;
  const dStr = dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${neg ? '-' : ''}$${dStr}.${cents.toString().padStart(2, '0')}`;
}

function computeAlcoaScore(controls) {
  const list = Array.isArray(controls) ? controls : [];
  if (list.length === 0) return { scoreBps: 0, scorePct: '0.00', pillars: {} };
  const pillars = {};
  let metCount = 0;
  for (const c of list) {
    const p = c.alcoaPillar || 'ACCURATE';
    if (!pillars[p]) pillars[p] = { total: 0, met: 0 };
    pillars[p].total += 1;
    if (c.status === 'IMPLEMENTED' || c.status === 'WAIVED') {
      pillars[p].met += 1;
      metCount += 1;
    }
  }
  const scoreBps = Math.round((metCount * 10000) / list.length);
  return {
    scoreBps,
    scorePct: (scoreBps / 100).toFixed(2),
    metCount,
    totalCount: list.length,
    pillars,
  };
}

module.exports = {
  GXP_DOMAINS,
  GAMP_CATEGORIES,
  SIGNATURE_MEANINGS,
  NON_WAIVABLE_CONTROLS,
  GXP_CONTROL_CATALOG,
  validateFeiNumber,
  validateDunsNumber,
  validateEudraSiteId,
  scanForUnblindedSubjectPhi,
  assertSubjectPhiSafe,
  classifyGampAndCsa,
  evaluateProtocolExecution,
  computeCapaSlaDays,
  computeRegulatoryExposureCents,
  formatCentsUsd,
  computeAlcoaScore,
};
