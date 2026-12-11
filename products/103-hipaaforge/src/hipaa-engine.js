'use strict';

const { sha256Hex, canonicalStringify } = require('./security');

const HIPAA_ENTITY_TYPES = {
  COVERED_ENTITY_PROVIDER: {
    code: 'COVERED_ENTITY_PROVIDER',
    label: 'Covered Entity — Healthcare Provider (45 CFR §160.103)',
    requiresNpi: true,
    mustExecuteBaasWithVendors: true,
    nprm2025Mandatory: true,
    breachAuthority: 'HHS_OCR_DIRECT',
  },
  COVERED_ENTITY_HEALTH_PLAN: {
    code: 'COVERED_ENTITY_HEALTH_PLAN',
    label: 'Covered Entity — Health Plan / Payer (45 CFR §160.103)',
    requiresNpi: false,
    mustExecuteBaasWithVendors: true,
    nprm2025Mandatory: true,
    breachAuthority: 'HHS_OCR_DIRECT',
  },
  COVERED_ENTITY_CLEARINGHOUSE: {
    code: 'COVERED_ENTITY_CLEARINGHOUSE',
    label: 'Covered Entity — Healthcare Clearinghouse (45 CFR §160.103)',
    requiresNpi: false,
    mustExecuteBaasWithVendors: true,
    nprm2025Mandatory: true,
    breachAuthority: 'HHS_OCR_DIRECT',
  },
  BUSINESS_ASSOCIATE: {
    code: 'BUSINESS_ASSOCIATE',
    label: 'Business Associate — Healthtech / RCM / Cloud Vendor (45 CFR §160.103)',
    requiresNpi: false,
    mustExecuteBaasWithVendors: true,
    nprm2025Mandatory: true,
    breachAuthority: 'NOTIFY_COVERED_ENTITY',
  },
  SUBCONTRACTOR_BA: {
    code: 'SUBCONTRACTOR_BA',
    label: 'Subcontractor Business Associate (45 CFR §164.308(b)(2))',
    requiresNpi: false,
    mustExecuteBaasWithVendors: true,
    nprm2025Mandatory: true,
    breachAuthority: 'NOTIFY_UPSTREAM_BA',
  },
  HYBRID_ENTITY: {
    code: 'HYBRID_ENTITY',
    label: 'Hybrid Entity — Designated Health Care Component (45 CFR §164.105)',
    requiresNpi: false,
    mustExecuteBaasWithVendors: true,
    nprm2025Mandatory: true,
    breachAuthority: 'HHS_OCR_DIRECT',
  },
};

const HIPAA_SAFEGUARD_FAMILIES = [
  { code: 'ADMIN', title: 'Administrative Safeguards (45 CFR §164.308)' },
  { code: 'PHYSICAL', title: 'Physical Safeguards (45 CFR §164.310)' },
  { code: 'TECHNICAL', title: 'Technical Safeguards (45 CFR §164.312)' },
  { code: 'ORG', title: 'Organizational Requirements & BAA (45 CFR §164.314 / §164.504)' },
  { code: 'DOCS', title: 'Policies, Documentation & 6-Yr Retention (45 CFR §164.316)' },
  { code: 'NPRM2025', title: '2025/2026 HHS OCR NPRM Hardened Mandates' },
];

// 24 authoritative 45 CFR Part 164 + 2025/2026 HHS OCR NPRM Security Rule Controls
const HIPAA_CONTROLS_CATALOG = [
  // Administrative Safeguards (§164.308)
  { id: '164.308(a)(1)(ii)(A)', family: 'ADMIN', title: 'Annual ePHI Security Risk Analysis (SRA)', specification: 'REQUIRED', nprmMandatory: true, weight: 5 },
  { id: '164.308(a)(1)(ii)(B)', family: 'ADMIN', title: 'Risk Management Remediation Plan', specification: 'REQUIRED', nprmMandatory: true, weight: 5 },
  { id: '164.308(a)(1)(ii)(C)', family: 'ADMIN', title: 'Workforce Sanction Policy', specification: 'REQUIRED', nprmMandatory: false, weight: 3 },
  { id: '164.308(a)(1)(ii)(D)', family: 'ADMIN', title: 'Information System Activity Review & SIEM Audit', specification: 'REQUIRED', nprmMandatory: true, weight: 4 },
  { id: '164.308(a)(2)', family: 'ADMIN', title: 'Assigned HIPAA Security Officer', specification: 'REQUIRED', nprmMandatory: true, weight: 4 },
  { id: '164.308(a)(3)(ii)(C)', family: 'ADMIN', title: 'Workforce Termination Access Revocation (<= 24h NPRM)', specification: 'REQUIRED', nprmMandatory: true, weight: 5 },
  { id: '164.308(a)(5)(ii)(A)', family: 'ADMIN', title: 'Annual HIPAA Security Awareness & Phishing Training', specification: 'REQUIRED', nprmMandatory: true, weight: 3 },
  { id: '164.308(a)(6)(ii)', family: 'ADMIN', title: 'Security Incident Response & HITECH LoProCo Triage', specification: 'REQUIRED', nprmMandatory: true, weight: 5 },
  { id: '164.308(a)(7)(ii)(A)', family: 'ADMIN', title: 'Data Backup Plan & Immutable ePHI Snapshots', specification: 'REQUIRED', nprmMandatory: true, weight: 5 },
  { id: '164.308(a)(7)(ii)(B)', family: 'ADMIN', title: 'Disaster Recovery Plan & 72-Hour ePHI Restore Drill', specification: 'REQUIRED', nprmMandatory: true, weight: 5 },
  // Physical Safeguards (§164.310)
  { id: '164.310(a)(1)', family: 'PHYSICAL', title: 'Facility Access Controls & Visitor Logs', specification: 'REQUIRED', nprmMandatory: false, weight: 3 },
  { id: '164.310(b)', family: 'PHYSICAL', title: 'Workstation Use & Auto-Lock Enforcement', specification: 'REQUIRED', nprmMandatory: false, weight: 3 },
  { id: '164.310(d)(2)(i)', family: 'PHYSICAL', title: 'Device & Media Disposal (NIST SP 800-88 Sanitization)', specification: 'REQUIRED', nprmMandatory: true, weight: 4 },
  // Technical Safeguards (§164.312)
  { id: '164.312(a)(2)(i)', family: 'TECHNICAL', title: 'Unique User Identification & Minimum-Necessary RBAC', specification: 'REQUIRED', nprmMandatory: true, weight: 5 },
  { id: '164.312(a)(2)(iv)', family: 'TECHNICAL', title: 'ePHI Encryption at Rest (AES-256 / NIST SP 800-111)', specification: 'REQUIRED', nprmMandatory: true, weight: 5 },
  { id: '164.312(b)', family: 'TECHNICAL', title: 'Audit Controls & Tamper-Evident ePHI Access Logs', specification: 'REQUIRED', nprmMandatory: true, weight: 5 },
  { id: '164.312(c)(1)', family: 'TECHNICAL', title: 'ePHI Integrity Controls & Anti-Malware/EDR', specification: 'REQUIRED', nprmMandatory: true, weight: 4 },
  { id: '164.312(d)', family: 'TECHNICAL', title: 'Person/Entity Authentication & Phishing-Resistant MFA', specification: 'REQUIRED', nprmMandatory: true, weight: 5 },
  { id: '164.312(e)(2)(ii)', family: 'TECHNICAL', title: 'Transmission Security (TLS 1.2+/1.3 NIST SP 800-52)', specification: 'REQUIRED', nprmMandatory: true, weight: 5 },
  // Organizational & Documentation (§164.314 / §164.316)
  { id: '164.314(a)(2)(i)', family: 'ORG', title: 'Executed BAA & Subcontractor Flow-Down Ledger', specification: 'REQUIRED', nprmMandatory: true, weight: 5 },
  { id: '164.316(b)(2)(i)', family: 'DOCS', title: '6-Year Statutory Policy & Documentation Retention', specification: 'REQUIRED', nprmMandatory: true, weight: 4 },
  // 2025/2026 HHS OCR NPRM Hardened Mandates
  { id: 'NPRM-2025-ASSET-MAP', family: 'NPRM2025', title: 'Annual ePHI Technology Asset Inventory & Network Map', specification: 'REQUIRED', nprmMandatory: true, weight: 4 },
  { id: 'NPRM-2025-SEG-NET', family: 'NPRM2025', title: 'ePHI Enclave Network Segmentation & Zero-Trust Micro-Perimeter', specification: 'REQUIRED', nprmMandatory: true, weight: 4 },
  { id: 'NPRM-2025-VULN-PEN', family: 'NPRM2025', title: '6-Month Vulnerability Scans & Annual Penetration Testing', specification: 'REQUIRED', nprmMandatory: true, weight: 4 },
];

const MANDATORY_BAA_CLAUSES = [
  'PERMITTED_USES',
  'SAFEGUARDS_45_CFR_164',
  'BREACH_REPORTING_SLA',
  'SUBCONTRACTOR_FLOWDOWN',
  'PHI_ACCESS_AMENDMENT_ACCOUNTING',
  'HHS_BOOKS_ACCESS',
  'TERMINATION_RETURN_DESTROY',
  'NPRM_24H_CONTINGENCY_NOTICE',
];

// HITECH Civil Monetary Penalty (CMP) Tiers (45 CFR §160.404 — inflation-adjusted integer cents)
const HITECH_CMP_TIERS = {
  TIER_1_UNKNOWING: {
    tier: 1,
    label: 'Tier 1 — Did Not Know (45 CFR §160.404(b)(2)(i))',
    minPerViolationCents: 14100n,      // $141
    maxPerViolationCents: 7116200n,    // $71,162
    annualCapCents: 213483100n,        // $2,134,831
  },
  TIER_2_REASONABLE_CAUSE: {
    tier: 2,
    label: 'Tier 2 — Reasonable Cause (45 CFR §160.404(b)(2)(ii))',
    minPerViolationCents: 142400n,     // $1,424
    maxPerViolationCents: 7116200n,    // $71,162
    annualCapCents: 213483100n,        // $2,134,831
  },
  TIER_3_WILLFUL_CORRECTED: {
    tier: 3,
    label: 'Tier 3 — Willful Neglect, Corrected <= 30d (45 CFR §160.404(b)(2)(iii))',
    minPerViolationCents: 1423200n,    // $14,232
    maxPerViolationCents: 7116200n,    // $71,162
    annualCapCents: 213483100n,        // $2,134,831
  },
  TIER_4_WILLFUL_UNCORRECTED: {
    tier: 4,
    label: 'Tier 4 — Willful Neglect, Not Corrected (45 CFR §160.404(b)(2)(iv))',
    minPerViolationCents: 7116200n,    // $71,162
    maxPerViolationCents: 213483100n,  // $2,134,831
    annualCapCents: 213483100n,        // $2,134,831
  },
};

function formatBpsPercent(numeratorBigInt, denominatorBigInt) {
  if (denominatorBigInt <= 0n) return '0.00';
  const bps = (numeratorBigInt * 10000n) / denominatorBigInt;
  const whole = bps / 100n;
  const frac = (bps % 100n).toString().padStart(2, '0');
  return `${whole}.${frac}`;
}

function parseExactCents(value) {
  if (typeof value === 'bigint') return value < 0n ? 0n : value;
  const str = String(value === undefined || value === null || value === '' ? '0' : value).trim();
  if (/^\d+$/.test(str)) return BigInt(str);
  const num = Number(str);
  if (!Number.isFinite(num) || num < 0) return 0n;
  return BigInt(Math.round(num));
}

// Authentic CMS National Provider Identifier (NPI) ISO/IEC 7812 Luhn Validator with US "80840" Healthcare Prefix
function validateNpi(rawNpi) {
  const cleaned = String(rawNpi || '').trim().replace(/[\s-]/g, '');
  if (!/^[12]\d{9}$/.test(cleaned)) {
    return {
      valid: false,
      npi: cleaned,
      error: 'NPI must be 10 digits starting with 1 (Individual) or 2 (Organization)',
    };
  }
  const prefixed = `80840${cleaned}`;
  let sum = 0;
  let shouldDouble = false;
  for (let i = prefixed.length - 1; i >= 0; i -= 1) {
    let digit = Number(prefixed[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  const valid = sum % 10 === 0;
  return {
    valid,
    npi: cleaned,
    entityCategory: cleaned.startsWith('1') ? 'TYPE_1_INDIVIDUAL_OR_PROVIDER' : 'TYPE_2_ORGANIZATION',
    luhnChecksumMod10: sum % 10,
    error: valid ? null : 'NPI failed CMS ISO/IEC 7812 Luhn check with 80840 prefix',
  };
}

function validateEin(rawEin) {
  const cleaned = String(rawEin || '').trim();
  const match = cleaned.match(/^(\d{2})-?(\d{7})$/);
  if (!match) {
    return { valid: false, ein: cleaned, error: 'IRS EIN must match XX-XXXXXXX (9 digits)' };
  }
  const prefix = Number(match[1]);
  const invalidPrefixes = new Set([0, 7, 8, 9, 17, 18, 19, 28, 29, 49, 69, 70, 78, 79, 89, 96, 97]);
  if (invalidPrefixes.has(prefix)) {
    return { valid: false, ein: `${match[1]}-${match[2]}`, error: `Invalid IRS EIN campus prefix ${match[1]}` };
  }
  return { valid: true, ein: `${match[1]}-${match[2]}`, error: null };
}

function classifyHipaaEntity(input = {}) {
  const type = String(input.entityType || 'BUSINESS_ASSOCIATE').trim().toUpperCase();
  const profile = HIPAA_ENTITY_TYPES[type] || HIPAA_ENTITY_TYPES.BUSINESS_ASSOCIATE;
  const storesEphi = input.storesEphi !== false;
  const usesSubcontractors = Boolean(input.usesSubcontractors);
  const annualRecordsVolume = Number(input.annualEphiRecords || 0);
  const ocrAuditTier =
    annualRecordsVolume >= 500000
      ? 'HIGH_SCRUTINY_OCR_TIER_1'
      : annualRecordsVolume >= 50000
        ? 'ELEVATED_OCR_TIER_2'
        : 'STANDARD_OCR_TIER_3';
  return {
    entityType: profile.code,
    label: profile.label,
    storesEphi,
    nprm2025Mandatory: profile.nprm2025Mandatory,
    requiresBaaFlowDown: profile.mustExecuteBaasWithVendors && usesSubcontractors,
    breachAuthority: profile.breachAuthority,
    ocrAuditTier,
    statutoryRetentionYears: 6,
    maxRestoreRtoHours: 72,
    maxTerminationRevocationHours: 24,
  };
}

// HIPAA Safe Harbor 18 Identifiers Leak Scanner (keeps Vault metadata & logs ePHI-free)
function scanForPhiIdentifiers(text) {
  const str = String(text || '');
  const findings = [];
  if (/\b\d{3}-\d{2}-\d{4}\b/.test(str)) {
    findings.push({ identifier: 'SSN_45_CFR_164_514_b_2_vii', severity: 'CRITICAL', detail: 'US Social Security Number pattern detected' });
  }
  if (/\bMRN[-:\s#]*\d{5,12}\b/i.test(str)) {
    findings.push({ identifier: 'MRN_45_CFR_164_514_b_2_viii', severity: 'HIGH', detail: 'Medical Record Number (MRN) pattern detected' });
  }
  if (/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i.test(str) && /patient|dob|diagnosis|icd-?10/i.test(str)) {
    findings.push({ identifier: 'PATIENT_EMAIL_PHI', severity: 'HIGH', detail: 'Email paired with clinical/patient context detected' });
  }
  if (/\b(?:DOB|Date of Birth)[:\s]+\d{1,2}[/-]\d{1,2}[/-](?:19|20)\d{2}\b/i.test(str)) {
    findings.push({ identifier: 'PATIENT_DOB_45_CFR_164_514_b_2_iii', severity: 'HIGH', detail: 'Patient Date of Birth detected' });
  }
  if (/\b(?:4\d{3}|5[1-5]\d{2})[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b/.test(str)) {
    findings.push({ identifier: 'ACCOUNT_PAYMENT_NUMBER', severity: 'HIGH', detail: 'Financial/account number pattern detected' });
  }
  return {
    ePhiSafe: findings.length === 0,
    findingCount: findings.length,
    findings,
  };
}

function evaluateEntityControls(entity, controlStates = {}) {
  let totalWeight = 0n;
  let implementedWeight = 0n;
  let nprmTotal = 0n;
  let nprmImplemented = 0n;
  const rows = [];
  const gaps = [];

  for (const ctrl of HIPAA_CONTROLS_CATALOG) {
    const st = controlStates[ctrl.id] || {
      status: 'NOT_ASSESSED',
      evidenceRef: '',
      owner: '',
      updatedAt: null,
    };
    const isPass = st.status === 'IMPLEMENTED' || st.status === 'VERIFIED_BY_ASSESSOR';
    const w = BigInt(ctrl.weight);
    totalWeight += w;
    if (isPass) implementedWeight += w;
    if (ctrl.nprmMandatory) {
      nprmTotal += 1n;
      if (isPass) nprmImplemented += 1n;
    }
    if (!isPass) {
      gaps.push({
        controlId: ctrl.id,
        family: ctrl.family,
        title: ctrl.title,
        nprmMandatory: ctrl.nprmMandatory,
        status: st.status,
      });
    }
    rows.push({
      ...ctrl,
      status: st.status,
      evidenceRef: st.evidenceRef || '',
      owner: st.owner || '',
      updatedAt: st.updatedAt || null,
      compliant: isPass,
    });
  }

  const readinessPct = formatBpsPercent(implementedWeight, totalWeight);
  const nprmReadinessPct = formatBpsPercent(nprmImplemented, nprmTotal);

  return {
    entityId: entity.id,
    totalControls: HIPAA_CONTROLS_CATALOG.length,
    implementedControls: rows.filter((r) => r.compliant).length,
    nprmMandatoryTotal: Number(nprmTotal),
    nprmMandatoryImplemented: Number(nprmImplemented),
    readinessPct,
    nprmReadinessPct,
    readinessBps: Number(totalWeight > 0n ? (implementedWeight * 10000n) / totalWeight : 0n),
    nprmReadinessBps: Number(nprmTotal > 0n ? (nprmImplemented * 10000n) / nprmTotal : 0n),
    gaps,
    controls: rows,
  };
}

// NIST SP 800-30 / 45 CFR §164.308(a)(1)(ii)(A) Security Risk Analysis (SRA) Risk Scorer
function scoreSraRisk(input = {}) {
  const likelihood = Math.min(5, Math.max(1, Math.round(Number(input.likelihood || 3))));
  const impact = Math.min(5, Math.max(1, Math.round(Number(input.impact || 3))));
  const score = likelihood * impact;
  let severity = 'LOW';
  let slaDays = 180;
  if (score >= 20) {
    severity = 'CRITICAL';
    slaDays = 15;
  } else if (score >= 12) {
    severity = 'HIGH';
    slaDays = 30;
  } else if (score >= 6) {
    severity = 'MODERATE';
    slaDays = 90;
  }
  const identifiedAt = input.identifiedAt ? new Date(input.identifiedAt) : new Date();
  const safeIdentified = Number.isNaN(identifiedAt.getTime()) ? new Date() : identifiedAt;
  const dueDate = new Date(safeIdentified.getTime() + slaDays * 86400 * 1000);
  const remediationBudgetCents = parseExactCents(input.remediationBudgetCents || '0');
  const nowMs = input.nowMs ? Number(input.nowMs) : Date.now();
  const status = String(input.status || 'OPEN').toUpperCase();
  const overdue = status !== 'CLOSED' && nowMs > dueDate.getTime();
  return {
    likelihood,
    impact,
    riskScore: score,
    severity,
    slaDays,
    identifiedAt: safeIdentified.toISOString(),
    statutoryDueDate: dueDate.toISOString(),
    overdue,
    remediationBudgetCents: remediationBudgetCents.toString(),
  };
}

// 45 CFR §164.504(e) + 2025 NPRM BAA Statutory Clause Linter
function lintBaaClauses(input = {}) {
  const clauses = Array.isArray(input.clauses)
    ? input.clauses.map((c) => String(c).trim().toUpperCase())
    : [];
  const clauseSet = new Set(clauses);
  const missingClauses = MANDATORY_BAA_CLAUSES.filter((c) => !clauseSet.has(c));
  const breachNoticeHours = Number(input.breachNoticeHours || 0);
  const maxStatutoryHours = 60 * 24; // 60 days = 1440 hours
  const breachNoticeValid = Number.isFinite(breachNoticeHours) && breachNoticeHours > 0 && breachNoticeHours <= maxStatutoryHours;
  const issues = [];
  if (missingClauses.length > 0) {
    issues.push(`Missing 45 CFR §164.504(e) / NPRM clauses: ${missingClauses.join(', ')}`);
  }
  if (!breachNoticeValid) {
    issues.push('Breach reporting SLA hours must be between 1 and 1440 hours (60 calendar days)');
  }
  if (input.subcontractorFlowDownRequired && !clauseSet.has('SUBCONTRACTOR_FLOWDOWN')) {
    issues.push('45 CFR §164.308(b)(2) requires downstream subcontractor BAA flow-down');
  }
  const expiresAt = input.expiresAt ? new Date(input.expiresAt) : null;
  const expired = Boolean(expiresAt && !Number.isNaN(expiresAt.getTime()) && Date.now() > expiresAt.getTime());
  if (expired) {
    issues.push(`BAA expired on ${expiresAt.toISOString()}`);
  }
  return {
    compliant: issues.length === 0,
    presentCount: MANDATORY_BAA_CLAUSES.length - missingClauses.length,
    totalMandatory: MANDATORY_BAA_CLAUSES.length,
    missingClauses,
    breachNoticeHours,
    breachNoticeValid,
    expired,
    issues,
  };
}

// HITECH 4-Factor LoProCo Breach Adjudicator + HHS Safe Harbor Encryption Rule + 60-Day Clocks + CMP Exposure
function adjudicateBreachLoProCo(input = {}) {
  const individualsAffected = Math.max(0, Math.floor(Number(input.individualsAffected || 0)));
  const discoveredAt = input.discoveredAt ? new Date(input.discoveredAt) : new Date();
  const safeDiscovered = Number.isNaN(discoveredAt.getTime()) ? new Date() : discoveredAt;
  const encryptedNistSafeHarbor = Boolean(input.encryptedNistSafeHarbor);
  const encryptionKeyCompromised = Boolean(input.encryptionKeyCompromised);

  // 45 CFR §164.402: Unsecured PHI Safe Harbor — Encrypted per NIST SP 800-111 / 800-52 without key compromise is NOT a breach
  const safeHarborExempt = encryptedNistSafeHarbor && !encryptionKeyCompromised;

  // Factor 1: Nature & Extent of PHI (0..30)
  const natureMap = {
    CLINICAL_DIAGNOSIS_SSN: 30,
    BEHAVIORAL_HEALTH_HIV_SUD: 30,
    FULL_EHR_RECORD: 28,
    BILLING_DEMOGRAPHICS: 20,
    LIMITED_DATASET: 10,
    DEIDENTIFIED_METADATA: 2,
  };
  const f1Key = String(input.natureAndExtentOfPhi || 'BILLING_DEMOGRAPHICS').toUpperCase();
  const f1Score = natureMap[f1Key] ?? 22;

  // Factor 2: Unauthorized Person Who Used/Received PHI (0..25)
  const actorMap = {
    EXTERNAL_RANSOMWARE_ACTOR: 25,
    UNAUTHORIZED_PUBLIC: 25,
    UNAUTHORIZED_VENDOR: 18,
    MISDIRECTED_PATIENT: 14,
    ANOTHER_HIPAA_COVERED_ENTITY: 6,
    INTERNAL_AUTHORIZED_ERROR: 8,
  };
  const f2Key = String(input.unauthorizedPerson || 'UNAUTHORIZED_PUBLIC').toUpperCase();
  const f2Score = actorMap[f2Key] ?? 20;

  // Factor 3: Whether PHI Was Actually Acquired or Viewed (0..25)
  const acquiredMap = {
    YES_EXFILTRATED: 25,
    YES_VIEWED: 22,
    UNKNOWN_FORENSICS_INCOMPLETE: 20,
    NO_FORENSICALLY_PROVEN: 3,
  };
  const f3Key = String(input.actuallyAcquiredOrViewed || 'UNKNOWN_FORENSICS_INCOMPLETE').toUpperCase();
  const f3Score = acquiredMap[f3Key] ?? 20;

  // Factor 4: Extent to Which Risk Was Mitigated (0..20)
  const mitigationMap = {
    NONE: 20,
    PARTIAL: 12,
    PASSWORD_REVOKED_ONLY: 10,
    SIGNED_DESTRUCTION_ASSURANCE: 4,
    IMMEDIATE_RECALL_VERIFIED: 2,
  };
  const f4Key = String(input.mitigationExtent || 'NONE').toUpperCase();
  const f4Score = mitigationMap[f4Key] ?? 15;

  const compromiseProbabilityScore = safeHarborExempt ? 0 : Math.min(100, f1Score + f2Score + f3Score + f4Score);
  const presumptionOfBreach = !safeHarborExempt && compromiseProbabilityScore >= 35;
  const determination = safeHarborExempt
    ? 'SAFE_HARBOR_EXEMPT'
    : presumptionOfBreach
      ? 'REPORTABLE_BREACH'
      : 'LOW_PROBABILITY_OF_COMPROMISE';

  const isMajorBreach500Plus = presumptionOfBreach && individualsAffected >= 500;
  const deadline60Days = new Date(safeDiscovered.getTime() + 60 * 86400 * 1000);
  const yearEndAnnualLogDeadline = new Date(Date.UTC(safeDiscovered.getUTCFullYear() + 1, 2, 1, 23, 59, 59)); // March 1 next year

  const nowMs = input.nowMs ? Number(input.nowMs) : Date.now();
  const daysRemaining60d = Math.ceil((deadline60Days.getTime() - nowMs) / (86400 * 1000));

  // HITECH Civil Monetary Penalty (CMP) Exposure in exact BigInt cents
  const cmpTierKey = String(input.cmpTier || (isMajorBreach500Plus ? 'TIER_3_WILLFUL_CORRECTED' : 'TIER_2_REASONABLE_CAUSE')).toUpperCase();
  const tierDef = HITECH_CMP_TIERS[cmpTierKey] || HITECH_CMP_TIERS.TIER_2_REASONABLE_CAUSE;
  const violationsCount = BigInt(Math.max(1, individualsAffected));
  const rawMin = presumptionOfBreach ? violationsCount * tierDef.minPerViolationCents : 0n;
  const rawMax = presumptionOfBreach ? violationsCount * tierDef.maxPerViolationCents : 0n;
  const estimatedMinPenaltyCents = rawMin > tierDef.annualCapCents ? tierDef.annualCapCents : rawMin;
  const estimatedMaxPenaltyCents = rawMax > tierDef.annualCapCents ? tierDef.annualCapCents : rawMax;

  return {
    safeHarborExempt,
    determination,
    presumptionOfBreach,
    compromiseProbabilityScore,
    factors: {
      natureAndExtentOfPhi: { key: f1Key, score: f1Score },
      unauthorizedPerson: { key: f2Key, score: f2Score },
      actuallyAcquiredOrViewed: { key: f3Key, score: f3Score },
      mitigationExtent: { key: f4Key, score: f4Score },
    },
    individualsAffected,
    isMajorBreach500Plus,
    wallOfShameListingRequired: isMajorBreach500Plus,
    mediaNoticeRequired: isMajorBreach500Plus,
    hhsOcrImmediateNoticeRequired: isMajorBreach500Plus,
    hhsOcrAnnualLogOnly: presumptionOfBreach && !isMajorBreach500Plus,
    discoveredAt: safeDiscovered.toISOString(),
    individualNoticeDeadline: deadline60Days.toISOString(),
    hhsOcrNoticeDeadline: isMajorBreach500Plus
      ? deadline60Days.toISOString()
      : yearEndAnnualLogDeadline.toISOString(),
    daysRemaining60d,
    cmpTier: cmpTierKey,
    estimatedMinPenaltyCents: estimatedMinPenaltyCents.toString(),
    estimatedMaxPenaltyCents: estimatedMaxPenaltyCents.toString(),
  };
}

// 2025/2026 HHS OCR NPRM 72-Hour ePHI Contingency & Backup Restore Drill Evaluator
function evaluateRestoreDrill(input = {}) {
  const actualRtoHours = Number(input.actualRtoHours ?? 999);
  const maxAllowedRtoHours = 72;
  const immutableBackupVerified = Boolean(input.immutableBackupVerified);
  const checksumIntegrityVerified = Boolean(input.checksumIntegrityVerified);
  const executedAt = input.executedAt ? new Date(input.executedAt) : new Date();
  const safeExecuted = Number.isNaN(executedAt.getTime()) ? new Date() : executedAt;
  const ageDays = Math.floor((Date.now() - safeExecuted.getTime()) / (86400 * 1000));
  const freshWithin365d = ageDays <= 365;
  const issues = [];
  if (!Number.isFinite(actualRtoHours) || actualRtoHours > maxAllowedRtoHours) {
    issues.push(`Actual RTO ${actualRtoHours}h exceeds 2025 NPRM 72-hour ePHI restoration mandate`);
  }
  if (!immutableBackupVerified) {
    issues.push('Immutable / air-gapped ePHI backup verification required');
  }
  if (!checksumIntegrityVerified) {
    issues.push('Restored ePHI database checksum/integrity verification required');
  }
  if (!freshWithin365d) {
    issues.push(`Restore drill is ${ageDays} days old (annual <= 365d testing required)`);
  }
  return {
    compliant: issues.length === 0,
    actualRtoHours,
    maxAllowedRtoHours,
    immutableBackupVerified,
    checksumIntegrityVerified,
    executedAt: safeExecuted.toISOString(),
    ageDays,
    freshWithin365d,
    issues,
  };
}

// HHS OCR Phase 2/3 Audit Protocol JSON Compiler
function compileOcrAuditProtocolJson(state, entity) {
  const controlEval = evaluateEntityControls(entity, (state.controlStates || {})[entity.id] || {});
  const risks = (state.risks || []).filter((r) => r.entityId === entity.id);
  const baas = (state.baas || []).filter((b) => b.entityId === entity.id);
  const breaches = (state.breaches || []).filter((b) => b.entityId === entity.id);
  const drills = (state.restoreDrills || []).filter((d) => d.entityId === entity.id);
  const accessReviews = (state.accessReviews || []).filter((a) => a.entityId === entity.id);

  const protocolDoc = {
    schema: 'HHS-OCR-HIPAA-AUDIT-PROTOCOL-v2026.1',
    generatedAt: new Date().toISOString(),
    entity: {
      id: entity.id,
      name: entity.name,
      entityType: entity.entityType,
      npi: entity.npi || null,
      ein: entity.ein,
      entityScope: entity.entityScope,
      securityOfficer: entity.securityOfficer,
      privacyOfficer: entity.privacyOfficer,
      lastSraCertifiedAt: entity.lastSraCertifiedAt || null,
      sraCertificateRef: entity.sraCertificate ? entity.sraCertificate.kid : null,
    },
    safeguardPosture: {
      totalControls: controlEval.totalControls,
      implementedControls: controlEval.implementedControls,
      readinessPct: controlEval.readinessPct,
      nprm2025ReadinessPct: controlEval.nprmReadinessPct,
      controls: controlEval.controls.map((c) => ({
        cfrCitation: c.id,
        family: c.family,
        title: c.title,
        nprmMandatory: c.nprmMandatory,
        status: c.status,
        evidenceRef: c.evidenceRef,
      })),
    },
    sraRiskRegister: risks.map((r) => ({
      id: r.id,
      controlId: r.controlId,
      assetName: r.assetName,
      severity: r.severity,
      riskScore: r.riskScore,
      statutoryDueDate: r.statutoryDueDate,
      remediationBudgetCents: r.remediationBudgetCents,
      status: r.status,
    })),
    baaChainRegister: baas.map((b) => ({
      id: b.id,
      counterpartyName: b.counterpartyName,
      counterpartyEin: b.counterpartyEin,
      relationshipRole: b.relationshipRole,
      breachNoticeHours: b.breachNoticeHours,
      clausesCompliant: b.clausesCompliant,
      expiresAt: b.expiresAt,
      status: b.status,
    })),
    hitechBreachLedger: breaches.map((b) => ({
      id: b.id,
      incidentTitle: b.incidentTitle,
      individualsAffected: b.individualsAffected,
      determination: b.determination,
      isMajorBreach500Plus: b.isMajorBreach500Plus,
      hhsOcrNoticeDeadline: b.hhsOcrNoticeDeadline,
      hhsOcrSubmittedAt: b.hhsOcrSubmittedAt || null,
      mediaNotifiedAt: b.mediaNotifiedAt || null,
      status: b.status,
    })),
    contingencyDrills: drills.map((d) => ({
      id: d.id,
      systemName: d.systemName,
      actualRtoHours: d.actualRtoHours,
      compliant: d.compliant,
      status: d.status,
      executedAt: d.executedAt,
    })),
    minimumNecessaryAccessReviews: accessReviews.map((a) => ({
      id: a.id,
      reviewPeriod: a.reviewPeriod,
      terminatedWithin24hPct: a.terminatedWithin24hPct,
      excessPrivilegeCount: a.excessPrivilegeCount,
      status: a.status,
    })),
  };

  const digestSha256 = sha256Hex(canonicalStringify(protocolDoc));
  return {
    ...protocolDoc,
    integrity: {
      algorithm: 'SHA-256',
      digestSha256,
    },
  };
}

module.exports = {
  HIPAA_ENTITY_TYPES,
  HIPAA_SAFEGUARD_FAMILIES,
  HIPAA_CONTROLS_CATALOG,
  MANDATORY_BAA_CLAUSES,
  HITECH_CMP_TIERS,
  formatBpsPercent,
  parseExactCents,
  validateNpi,
  validateEin,
  classifyHipaaEntity,
  scanForPhiIdentifiers,
  evaluateEntityControls,
  scoreSraRisk,
  lintBaaClauses,
  adjudicateBreachLoProCo,
  evaluateRestoreDrill,
  compileOcrAuditProtocolJson,
};
