'use strict';

const { sha256Hex } = require('./security');

// Authentic 110 NIST SP 800-171 Rev. 2 / Rev. 3 Security Requirements mapped to DoD Assessment Methodology v1.2.1
// Exact weights: 44 five-pt (220) + 14 three-pt (42) + 51 one-pt (51) + 1 prerequisite SSP 3.12.4 (0) = 313 total weight
// Exact official SPRS score range: +110 (all MET) down to -203 (all NOT_MET)
const NIST_FAMILIES = {
  AC: 'Access Control',
  AT: 'Awareness and Training',
  AU: 'Audit and Accountability',
  CM: 'Configuration Management',
  IA: 'Identification and Authentication',
  IR: 'Incident Response',
  MA: 'Maintenance',
  MP: 'Media Protection',
  PS: 'Personnel Security',
  PE: 'Physical Protection',
  RA: 'Risk Assessment',
  CA: 'Security Assessment',
  SC: 'System and Communications Protection',
  SI: 'System and Information Integrity',
};

const LEVEL1_SET = new Set([
  '3.1.1', '3.1.2', '3.1.20', '3.1.22',
  '3.5.1', '3.5.2', '3.8.3',
  '3.10.1', '3.10.3', '3.10.4', '3.10.5',
  '3.13.1', '3.13.5',
  '3.14.1', '3.14.2', '3.14.4', '3.14.5',
]);

// 32 CFR §170.21(a)(2)(iii) specifically prohibited from POA&M even if weight < 5
const EXPLICIT_NON_POAMABLE = new Set([
  '3.1.20', '3.1.22', '3.10.3', '3.10.4', '3.10.5', '3.12.4',
]);

// Partial-credit statutory controls under DoD Assessment Methodology v1.2.1
const PARTIAL_CREDIT_WEIGHTS = {
  '3.5.3': 3,   // MFA for remote/privileged only (-3) vs no MFA (-5)
  '3.13.11': 3, // Non-FIPS cryptography in use (-3) vs no cryptography (-5)
};

const RAW_CONTROLS = [
  // AC — Access Control (22: 7x5, 3x3, 12x1)
  ['AC', '3.1.1', 5, 'Limit system access to authorized users, processes, and devices'],
  ['AC', '3.1.2', 5, 'Limit system access to authorized transaction types and functions'],
  ['AC', '3.1.3', 1, 'Control the flow of CUI in accordance with approved authorizations'],
  ['AC', '3.1.4', 1, 'Separate duties of individuals to reduce risk of malevolent activity'],
  ['AC', '3.1.5', 3, 'Employ the principle of least privilege for security functions and information'],
  ['AC', '3.1.6', 1, 'Use non-privileged accounts or roles when accessing nonsecurity functions'],
  ['AC', '3.1.7', 1, 'Prevent non-privileged users from executing privileged functions'],
  ['AC', '3.1.8', 1, 'Limit unsuccessful logon attempts'],
  ['AC', '3.1.9', 1, 'Provide privacy and security notices consistent with CUI rules'],
  ['AC', '3.1.10', 1, 'Use session lock with pattern-hiding displays after inactivity'],
  ['AC', '3.1.11', 1, 'Terminate user sessions automatically after defined condition'],
  ['AC', '3.1.12', 5, 'Monitor and control remote access sessions'],
  ['AC', '3.1.13', 5, 'Employ cryptographic mechanisms to protect confidentiality of remote access'],
  ['AC', '3.1.14', 1, 'Route remote access via managed access control points'],
  ['AC', '3.1.15', 1, 'Authorize remote execution of privileged commands and security info access'],
  ['AC', '3.1.16', 5, 'Authorize wireless access prior to allowing such connections'],
  ['AC', '3.1.17', 5, 'Protect wireless access using authentication and encryption'],
  ['AC', '3.1.18', 1, 'Control connection of mobile devices'],
  ['AC', '3.1.19', 5, 'Encrypt CUI on mobile devices and mobile computing platforms'],
  ['AC', '3.1.20', 3, 'Verify and control/limit connections to external systems'],
  ['AC', '3.1.21', 1, 'Limit use of portable storage devices on external systems'],
  ['AC', '3.1.22', 3, 'Control CUI posted or processed on publicly accessible systems'],

  // AT — Awareness and Training (3: 2x5, 0x3, 1x1)
  ['AT', '3.2.1', 5, 'Ensure managers, administrators, and users are aware of CUI security risks'],
  ['AT', '3.2.2', 5, 'Ensure personnel are trained to carry out assigned security duties'],
  ['AT', '3.2.3', 1, 'Provide security awareness training on recognizing insider threats'],

  // AU — Audit and Accountability (9: 3x5, 2x3, 4x1)
  ['AU', '3.3.1', 5, 'Create and retain system audit logs for monitoring and investigation'],
  ['AU', '3.3.2', 3, 'Ensure actions of individual users can be uniquely traced to those users'],
  ['AU', '3.3.3', 3, 'Review and update logged events'],
  ['AU', '3.3.4', 1, 'Alert in the event of an audit logging process failure'],
  ['AU', '3.3.5', 5, 'Correlate audit record review, analysis, and reporting processes'],
  ['AU', '3.3.6', 1, 'Provide audit record reduction and report generation capability'],
  ['AU', '3.3.7', 1, 'Provide synchronized internal system clocks for audit timestamps'],
  ['AU', '3.3.8', 5, 'Protect audit information and logging tools from unauthorized access'],
  ['AU', '3.3.9', 1, 'Limit management of audit logging functionality to privileged users'],

  // CM — Configuration Management (9: 4x5, 2x3, 3x1)
  ['CM', '3.4.1', 5, 'Establish and maintain baseline configurations and inventories'],
  ['CM', '3.4.2', 5, 'Establish and enforce security configuration settings for IT products'],
  ['CM', '3.4.3', 1, 'Track, review, approve/disapprove, and log system changes'],
  ['CM', '3.4.4', 1, 'Analyze security impact of changes prior to implementation'],
  ['CM', '3.4.5', 3, 'Define, document, approve, and enforce physical and logical change restrictions'],
  ['CM', '3.4.6', 5, 'Employ principle of least functionality disabling unneeded ports/services'],
  ['CM', '3.4.7', 3, 'Restrict, disable, or prevent nonessential programs, functions, and ports'],
  ['CM', '3.4.8', 5, 'Apply deny-by-exception or allow-by-exception software execution policy'],
  ['CM', '3.4.9', 1, 'Control and monitor user-installed software'],

  // IA — Identification and Authentication (11: 4x5, 1x3, 6x1)
  ['IA', '3.5.1', 5, 'Identify system users, processes acting on behalf of users, and devices'],
  ['IA', '3.5.2', 5, 'Authenticate identities of users, processes, or devices before access'],
  ['IA', '3.5.3', 5, 'Use multifactor authentication for local and network access to accounts'],
  ['IA', '3.5.4', 1, 'Employ replay-resistant authentication mechanisms for network access'],
  ['IA', '3.5.5', 1, 'Prevent reuse of identifiers for a defined period'],
  ['IA', '3.5.6', 1, 'Disable identifiers after a defined period of inactivity'],
  ['IA', '3.5.7', 3, 'Enforce minimum password complexity and change of characters'],
  ['IA', '3.5.8', 1, 'Prohibit password reuse for a specified number of generations'],
  ['IA', '3.5.9', 1, 'Allow temporary password use for system logons with immediate change'],
  ['IA', '3.5.10', 5, 'Store and transmit only cryptographically-protected passwords'],
  ['IA', '3.5.11', 1, 'Obscure feedback of authentication information'],

  // IR — Incident Response (3: 2x5, 0x3, 1x1)
  ['IR', '3.6.1', 5, 'Establish operational incident-handling capability for organizational systems'],
  ['IR', '3.6.2', 5, 'Track, document, and report incidents to designated officials and DIBNet'],
  ['IR', '3.6.3', 1, 'Test the organizational incident response capability'],

  // MA — Maintenance (6: 1x5, 1x3, 4x1)
  ['MA', '3.7.1', 1, 'Perform maintenance on organizational systems'],
  ['MA', '3.7.2', 3, 'Provide controls on tools, techniques, and personnel for maintenance'],
  ['MA', '3.7.3', 1, 'Ensure equipment removed for off-site maintenance is sanitized of CUI'],
  ['MA', '3.7.4', 1, 'Check media containing diagnostic and test programs for malicious code'],
  ['MA', '3.7.5', 5, 'Require multifactor authentication to establish nonlocal maintenance sessions'],
  ['MA', '3.7.6', 1, 'Supervise maintenance activities of personnel without required authorization'],

  // MP — Media Protection (9: 3x5, 1x3, 5x1)
  ['MP', '3.8.1', 5, 'Protect system media containing CUI, both paper and digital'],
  ['MP', '3.8.2', 5, 'Limit access to CUI on system media to authorized users'],
  ['MP', '3.8.3', 5, 'Sanitize or destroy system media containing CUI before disposal or reuse'],
  ['MP', '3.8.4', 1, 'Mark media with necessary CUI markings and distribution limitations'],
  ['MP', '3.8.5', 1, 'Control access to media containing CUI and maintain transport accountability'],
  ['MP', '3.8.6', 3, 'Implement cryptographic mechanisms to protect CUI on digital media in transport'],
  ['MP', '3.8.7', 1, 'Control use of removable media on system components'],
  ['MP', '3.8.8', 1, 'Prohibit use of portable storage devices when devices have no identifiable owner'],
  ['MP', '3.8.9', 1, 'Protect confidentiality of backup CUI at storage locations'],

  // PS — Personnel Security (2: 1x5, 0x3, 1x1)
  ['PS', '3.9.1', 1, 'Screen individuals prior to authorizing access to systems containing CUI'],
  ['PS', '3.9.2', 5, 'Ensure CUI and systems are protected during personnel terminations/transfers'],

  // PE — Physical Protection (6: 2x5, 1x3, 3x1)
  ['PE', '3.10.1', 5, 'Limit physical access to organizational systems, equipment, and facilities'],
  ['PE', '3.10.2', 5, 'Protect and monitor the physical facility and support infrastructure'],
  ['PE', '3.10.3', 1, 'Escort visitors and monitor visitor activity'],
  ['PE', '3.10.4', 1, 'Maintain audit logs of physical access'],
  ['PE', '3.10.5', 1, 'Control and manage physical access devices'],
  ['PE', '3.10.6', 3, 'Enforce safeguarding measures for CUI at alternate work sites'],

  // RA — Risk Assessment (3: 2x5, 0x3, 1x1)
  ['RA', '3.11.1', 5, 'Periodically assess risk to operations, assets, and individuals from CUI processing'],
  ['RA', '3.11.2', 5, 'Scan for vulnerabilities in systems and applications periodically and on new threats'],
  ['RA', '3.11.3', 1, 'Remediate vulnerabilities in accordance with risk assessments'],

  // CA — Security Assessment (4: 2x5, 0x3, 1x1, 1x0)
  ['CA', '3.12.1', 5, 'Periodically assess security controls to determine effectiveness'],
  ['CA', '3.12.2', 1, 'Develop and implement plans of action (POA&Ms) to correct deficiencies'],
  ['CA', '3.12.3', 5, 'Monitor security controls on an ongoing basis to ensure continued effectiveness'],
  ['CA', '3.12.4', 0, 'Develop, document, and periodically update System Security Plans (SSP)'],

  // SC — System and Communications Protection (16: 6x5, 2x3, 8x1)
  ['SC', '3.13.1', 5, 'Monitor, control, and protect communications at external and key internal boundaries'],
  ['SC', '3.13.2', 5, 'Employ architectural designs and software engineering principles for security'],
  ['SC', '3.13.3', 1, 'Separate user functionality from system management functionality'],
  ['SC', '3.13.4', 1, 'Prevent unauthorized and unintended information transfer via shared resources'],
  ['SC', '3.13.5', 5, 'Implement subnetworks for publicly accessible system components (DMZ)'],
  ['SC', '3.13.6', 5, 'Deny network communications traffic by default and allow by exception'],
  ['SC', '3.13.7', 1, 'Prevent remote devices from simultaneously establishing split tunneling'],
  ['SC', '3.13.8', 3, 'Implement cryptographic mechanisms to prevent unauthorized CUI disclosure in transit'],
  ['SC', '3.13.9', 1, 'Terminate network connections associated with communications sessions at end/inactivity'],
  ['SC', '3.13.10', 1, 'Establish and manage cryptographic keys for cryptography employed in systems'],
  ['SC', '3.13.11', 5, 'Employ FIPS-validated cryptography when used to protect confidentiality of CUI'],
  ['SC', '3.13.12', 1, 'Prohibit remote activation of collaborative computing devices without indication'],
  ['SC', '3.13.13', 1, 'Control and monitor the use of mobile code'],
  ['SC', '3.13.14', 1, 'Control and monitor the use of Voice over Internet Protocol (VoIP) technologies'],
  ['SC', '3.13.15', 5, 'Protect the authenticity of communications sessions'],
  ['SC', '3.13.16', 3, 'Protect the confidentiality of CUI at rest'],

  // SI — System and Information Integrity (7: 5x5, 1x3, 1x1)
  ['SI', '3.14.1', 5, 'Identify, report, and correct system flaws in a timely manner'],
  ['SI', '3.14.2', 5, 'Provide protection from malicious code at designated system locations'],
  ['SI', '3.14.3', 1, 'Monitor system security alerts and advisories and take action'],
  ['SI', '3.14.4', 5, 'Update malicious code protection mechanisms when new releases are available'],
  ['SI', '3.14.5', 3, 'Perform periodic and real-time scans of systems and incoming files'],
  ['SI', '3.14.6', 5, 'Monitor organizational systems including inbound and outbound communications'],
  ['SI', '3.14.7', 5, 'Identify unauthorized use of organizational systems'],
];

const CONTROL_CATALOG = RAW_CONTROLS.map(([family, reqId, weight, title]) => {
  const cmmcId = `${family}.L2-${reqId}`;
  const isFivePoint = weight === 5;
  const poamEligible = !isFivePoint && !EXPLICIT_NON_POAMABLE.has(reqId);
  return {
    cmmcId,
    reqId,
    family,
    familyName: NIST_FAMILIES[family],
    weight,
    partialDeduction: PARTIAL_CREDIT_WEIGHTS[reqId] || null,
    title,
    level1: LEVEL1_SET.has(reqId),
    poamEligible,
    mandatorySspPrerequisite: reqId === '3.12.4',
  };
});

const CONTROL_BY_ID = new Map();
for (const ctrl of CONTROL_CATALOG) {
  CONTROL_BY_ID.set(ctrl.cmmcId, ctrl);
  CONTROL_BY_ID.set(ctrl.reqId, ctrl);
}

const MAX_SPRS_SCORE = 110;
const TOTAL_SPRS_WEIGHT = CONTROL_CATALOG.reduce((sum, c) => sum + c.weight, 0); // 313
const MIN_SPRS_SCORE = MAX_SPRS_SCORE - TOTAL_SPRS_WEIGHT; // -203
const CONDITIONAL_MIN_MET_COUNT = 88; // 80% of 110 per 32 CFR §170.21(a)(2)(i)
const POAM_MAX_DAYS = 180; // Hard 180-calendar-day statutory closeout cap per 32 CFR §170.21(b)
const DFARS_INCIDENT_SLA_HOURS = 72; // DFARS 252.204-7012(c)(1)(ii)
const DFARS_FORENSIC_RETENTION_DAYS = 90; // DFARS 252.204-7012(e)

const ALLOWED_CMMC_LEVELS = new Set(['LEVEL_1', 'LEVEL_2_SELF', 'LEVEL_2_C3PAO', 'LEVEL_3_DIBCAC']);
const ALLOWED_BRANCHES = new Set(['ARMY', 'NAVY', 'AIR_FORCE', 'SPACE_FORCE', 'DOD_JOINT']);
const ALLOWED_ASSET_SCOPES = new Set([
  'CUI_ENCLAVE',
  'SECURITY_PROTECTION_ASSET',
  'CONTRACTOR_RISK_MANAGED',
  'SPECIALIZED_ASSET',
  'OUT_OF_SCOPE',
]);

function validateCageCode(raw) {
  const cage = String(raw || '').trim().toUpperCase();
  if (!cage) return { valid: false, code: 'CAGE_REQUIRED', error: 'DoD CAGE code is required' };
  if (cage.length !== 5) {
    return { valid: false, code: 'CAGE_INVALID_LENGTH', error: 'DoD CAGE code must be exactly 5 characters' };
  }
  // NATO/DoD CAGE excludes ambiguous letters I and O
  if (!/^[0-9A-HJ-NP-Z]{5}$/.test(cage)) {
    return {
      valid: false,
      code: 'CAGE_INVALID_CHARSET',
      error: 'CAGE code must be 5 alphanumeric characters excluding I and O',
    };
  }
  return { valid: true, normalized: cage };
}

function validateSamUei(raw) {
  const uei = String(raw || '').trim().toUpperCase();
  if (!uei) return { valid: false, code: 'UEI_REQUIRED', error: 'SAM.gov UEI is required' };
  if (uei.length !== 12) {
    return { valid: false, code: 'UEI_INVALID_LENGTH', error: 'SAM.gov UEI must be exactly 12 characters' };
  }
  // GSA SAM.gov UEI excludes I and O and cannot begin with 0
  if (!/^[1-9A-HJ-NP-Z][0-9A-HJ-NP-Z]{11}$/.test(uei)) {
    return {
      valid: false,
      code: 'UEI_INVALID_FORMAT',
      error: 'SAM.gov UEI must be 12 alphanumeric characters excluding I/O and cannot start with 0',
    };
  }
  return { valid: true, normalized: uei };
}

function lintEnclaveSsp(enclave) {
  const errors = [];
  const warnings = [];
  const cageCheck = validateCageCode(enclave.cageCode);
  if (!cageCheck.valid) errors.push({ code: cageCheck.code, message: cageCheck.error });
  const ueiCheck = validateSamUei(enclave.samUei);
  if (!ueiCheck.valid) errors.push({ code: ueiCheck.code, message: ueiCheck.error });
  if (!ALLOWED_CMMC_LEVELS.has(enclave.targetLevel)) {
    errors.push({ code: 'INVALID_CMMC_LEVEL', message: `Unsupported CMMC target level "${enclave.targetLevel}"` });
  }
  if (!ALLOWED_BRANCHES.has(enclave.contractBranch)) {
    errors.push({ code: 'INVALID_BRANCH', message: `Unsupported DoD branch "${enclave.contractBranch}"` });
  }
  if (!ALLOWED_ASSET_SCOPES.has(enclave.assetCategory)) {
    errors.push({ code: 'INVALID_ASSET_CATEGORY', message: `Unsupported 32 CFR §170.19 asset category "${enclave.assetCategory}"` });
  }
  if (!enclave.sspVersion || !String(enclave.sspVersion).trim()) {
    errors.push({ code: 'SSP_VERSION_REQUIRED', message: 'CA.L2-3.12.4 requires a versioned System Security Plan (SSP)' });
  }
  if (enclave.usesExternalCsp && enclave.targetLevel !== 'LEVEL_1' && !enclave.fedrampModerateEquivalent) {
    errors.push({
      code: 'DFARS_FEDRAMP_MODERATE_REQUIRED',
      message: 'DFARS 252.204-7012(b)(2)(ii)(D) requires FedRAMP Moderate or DoD Equivalency for cloud CUI enclaves',
    });
  }
  if (enclave.targetLevel !== 'LEVEL_1' && !enclave.fips140ValidatedCrypto) {
    warnings.push({
      code: 'SC_3_13_11_FIPS_WARNING',
      message: 'SC.L2-3.13.11 requires FIPS 140-2/140-3 validated cryptography for CUI confidentiality',
    });
  }
  if (!Array.isArray(enclave.cuiCategories) || enclave.cuiCategories.length === 0) {
    warnings.push({ code: 'NO_CUI_CATEGORIES', message: 'No NARA CUI categories listed in SSP boundary' });
  }
  return {
    valid: errors.length === 0,
    errors,
    warnings,
  };
}

function createInitialControlStates(mode = 'ALL_MET') {
  const states = {};
  for (const ctrl of CONTROL_CATALOG) {
    states[ctrl.cmmcId] = {
      status: mode === 'ALL_NOT_MET' ? 'NOT_MET' : 'MET',
      implementationNotes:
        mode === 'ALL_NOT_MET'
          ? 'Pending implementation'
          : `Implemented and verified for ${ctrl.cmmcId}`,
      evidenceRef: mode === 'ALL_NOT_MET' ? null : `ev_${ctrl.reqId.replace(/\./g, '_')}`,
      updatedAt: new Date().toISOString(),
      updatedBy: 'seed',
    };
  }
  return states;
}

function calculateSprsScore(controlStates = {}, options = {}) {
  const targetLevel = options.targetLevel || 'LEVEL_2_C3PAO';
  const activePoams = Array.isArray(options.poams) ? options.poams : [];
  const nowMs = options.nowMs || Date.now();
  const poamByControl = new Map();
  for (const p of activePoams) {
    if (p.status !== 'CLOSED') {
      poamByControl.set(p.controlId, p);
    }
  }

  let deductions = 0;
  let metCount = 0;
  let partialCount = 0;
  let notMetCount = 0;
  let level1MetCount = 0;
  let level1TotalCount = 0;
  let sspMissing = false;

  const poamEligibleGaps = [];
  const nonPoamableGaps = [];
  const uncoveredPoamGaps = [];
  const overduePoams = [];
  const familyBreakdown = {};

  for (const fam of Object.keys(NIST_FAMILIES)) {
    familyBreakdown[fam] = {
      family: fam,
      name: NIST_FAMILIES[fam],
      total: 0,
      met: 0,
      notMet: 0,
      deductions: 0,
    };
  }

  for (const ctrl of CONTROL_CATALOG) {
    const entry = controlStates[ctrl.cmmcId] || controlStates[ctrl.reqId] || { status: 'NOT_MET' };
    const status = String(entry.status || 'NOT_MET').toUpperCase();
    const fam = familyBreakdown[ctrl.family];
    fam.total += 1;

    if (ctrl.level1) level1TotalCount += 1;

    if (status === 'MET') {
      metCount += 1;
      fam.met += 1;
      if (ctrl.level1) level1MetCount += 1;
    } else if (status === 'PARTIAL' && ctrl.partialDeduction !== null) {
      partialCount += 1;
      notMetCount += 1;
      fam.notMet += 1;
      deductions += ctrl.partialDeduction;
      fam.deductions += ctrl.partialDeduction;
      // Partial credit on 3.5.3 or 3.13.11 is still NOT MET and non-POA&M-able (5-pt base control)
      nonPoamableGaps.push({
        controlId: ctrl.cmmcId,
        weight: ctrl.weight,
        deduction: ctrl.partialDeduction,
        status: 'PARTIAL',
        reason: '5-point statutory control cannot be placed on a CMMC Conditional POA&M (32 CFR §170.21)',
      });
    } else {
      notMetCount += 1;
      fam.notMet += 1;
      deductions += ctrl.weight;
      fam.deductions += ctrl.weight;
      if (ctrl.mandatorySspPrerequisite) {
        sspMissing = true;
      }
      if (!ctrl.poamEligible) {
        nonPoamableGaps.push({
          controlId: ctrl.cmmcId,
          weight: ctrl.weight,
          deduction: ctrl.weight,
          status: 'NOT_MET',
          reason: ctrl.mandatorySspPrerequisite
            ? 'CA.L2-3.12.4 SSP is mandatory prerequisite; cannot score or POA&M without SSP'
            : 'Non-POA&M-able control under 32 CFR §170.21(a)(2)',
        });
      } else {
        const linkedPoam = poamByControl.get(ctrl.cmmcId);
        poamEligibleGaps.push({
          controlId: ctrl.cmmcId,
          weight: ctrl.weight,
          poamId: linkedPoam ? linkedPoam.id : null,
          dueDate: linkedPoam ? linkedPoam.dueDate : null,
        });
        if (!linkedPoam) {
          uncoveredPoamGaps.push(ctrl.cmmcId);
        } else if (Date.parse(linkedPoam.dueDate) < nowMs) {
          overduePoams.push({
            poamId: linkedPoam.id,
            controlId: ctrl.cmmcId,
            dueDate: linkedPoam.dueDate,
          });
        }
      }
    }
  }

  const sprsScore = MAX_SPRS_SCORE - deductions;
  // Exact integer basis points (0..10000) to avoid floating-point rounding drift
  const complianceBps = Math.floor((metCount * 10000) / CONTROL_CATALOG.length);
  const meets80PercentFloor = metCount >= CONDITIONAL_MIN_MET_COUNT;

  let certificationStatus = 'NOT_CERTIFIABLE';
  if (targetLevel === 'LEVEL_1') {
    certificationStatus = level1MetCount === level1TotalCount ? 'FINAL_CERTIFIED' : 'NOT_CERTIFIABLE';
  } else if (sspMissing) {
    certificationStatus = 'SSP_PREREQUISITE_MISSING';
  } else if (metCount === CONTROL_CATALOG.length) {
    certificationStatus = 'FINAL_CERTIFIED';
  } else if (
    meets80PercentFloor &&
    nonPoamableGaps.length === 0 &&
    uncoveredPoamGaps.length === 0 &&
    overduePoams.length === 0
  ) {
    certificationStatus = 'CONDITIONAL_ELIGIBLE';
  }

  return {
    sprsScore,
    maxScore: MAX_SPRS_SCORE,
    minScore: MIN_SPRS_SCORE,
    totalWeight: TOTAL_SPRS_WEIGHT,
    deductions,
    totalControls: CONTROL_CATALOG.length,
    metCount,
    partialCount,
    notMetCount,
    complianceBps,
    compliancePct: `${(complianceBps / 100).toFixed(2)}%`,
    meets80PercentFloor,
    minMetForConditional: CONDITIONAL_MIN_MET_COUNT,
    level1MetCount,
    level1TotalCount,
    sspMissing,
    poamEligibleGaps,
    nonPoamableGaps,
    uncoveredPoamGaps,
    overduePoams,
    certificationStatus,
    familyBreakdown: Object.values(familyBreakdown),
  };
}

function compileOscalSsp(enclave, scoreSummary, poams = []) {
  const deterministicUuidSeed = sha256Hex(`oscal-ssp:${enclave.id}:${enclave.cageCode}:${enclave.sspVersion}`);
  const uuid = [
    deterministicUuidSeed.slice(0, 8),
    deterministicUuidSeed.slice(8, 12),
    `4${deterministicUuidSeed.slice(13, 16)}`,
    `8${deterministicUuidSeed.slice(17, 20)}`,
    deterministicUuidSeed.slice(20, 32),
  ].join('-');

  const implementedRequirements = CONTROL_CATALOG.map((ctrl) => {
    const entry = (enclave.controlStates && enclave.controlStates[ctrl.cmmcId]) || { status: 'NOT_MET' };
    const linkedPoam = poams.find((p) => p.enclaveId === enclave.id && p.controlId === ctrl.cmmcId && p.status !== 'CLOSED');
    return {
      uuid: sha256Hex(`${enclave.id}:${ctrl.cmmcId}`).slice(0, 36),
      'control-id': ctrl.reqId,
      props: [
        { name: 'cmmc-practice-id', value: ctrl.cmmcId },
        { name: 'sprs-weight', value: String(ctrl.weight) },
        { name: 'implementation-status', value: String(entry.status || 'NOT_MET').toLowerCase() },
        { name: 'poam-eligible', value: String(ctrl.poamEligible) },
        ...(linkedPoam ? [{ name: 'poam-id', value: linkedPoam.id }, { name: 'poam-due-date', value: linkedPoam.dueDate }] : []),
      ],
      statements: [
        {
          'statement-id': `${ctrl.reqId}_smt`,
          description: entry.implementationNotes || ctrl.title,
        },
      ],
    };
  });

  return {
    'system-security-plan': {
      uuid,
      metadata: {
        title: `${enclave.name} — NIST SP 800-171 / CMMC 2.0 System Security Plan`,
        'last-modified': enclave.updatedAt || new Date().toISOString(),
        version: enclave.sspVersion,
        'oscal-version': '1.1.2',
        props: [
          { name: 'cage-code', value: enclave.cageCode },
          { name: 'sam-uei', value: enclave.samUei },
          { name: 'cmmc-target-level', value: enclave.targetLevel },
          { name: 'contract-branch', value: enclave.contractBranch },
          { name: 'sprs-score', value: String(scoreSummary.sprsScore) },
          { name: 'certification-status', value: scoreSummary.certificationStatus },
        ],
      },
      'import-profile': {
        href: 'https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-171/rev2/json/NIST_SP-800-171_rev2_catalog.json',
      },
      'system-characteristics': {
        'system-ids': [{ 'identifier-type': 'https://ietf.org/rfc/rfc4122', id: enclave.id }],
        'system-name': enclave.name,
        description: enclave.boundaryDescription || `CUI Enclave for CAGE ${enclave.cageCode}`,
        'security-sensitivity-level': enclave.targetLevel === 'LEVEL_1' ? 'FCI' : 'CUI',
        'system-information': {
          'information-types': (enclave.cuiCategories || ['CTI']).map((cat) => ({
            title: `NARA CUI Category: ${cat}`,
            description: `Controlled Unclassified Information (${cat})`,
            categorizations: [{ system: 'https://www.archives.gov/cui', 'information-type-ids': [cat] }],
          })),
        },
        status: { state: enclave.status === 'CERTIFIED' ? 'operational' : 'under-development' },
      },
      'system-implementation': {
        components: [
          {
            uuid: sha256Hex(`comp:${enclave.id}:boundary`).slice(0, 36),
            type: 'this-system',
            title: enclave.name,
            description: `Asset Category: ${enclave.assetCategory}`,
            props: [
              { name: 'uses-external-csp', value: String(Boolean(enclave.usesExternalCsp)) },
              { name: 'fedramp-moderate-equivalent', value: String(Boolean(enclave.fedrampModerateEquivalent)) },
              { name: 'fips-140-validated-crypto', value: String(Boolean(enclave.fips140ValidatedCrypto)) },
            ],
            status: { state: 'operational' },
          },
        ],
      },
      'control-implementation': {
        description: `NIST SP 800-171 / 32 CFR Part 170 Control Implementation (${scoreSummary.metCount}/110 MET, SPRS ${scoreSummary.sprsScore})`,
        'implemented-requirements': implementedRequirements,
      },
    },
  };
}

function evaluateDfarsIncidentSla(incident, nowMs = Date.now()) {
  const discoveredMs = Date.parse(incident.discoveredAt);
  const deadlineMs = discoveredMs + DFARS_INCIDENT_SLA_HOURS * 3600 * 1000;
  const reportedMs = incident.dibnetSubmittedAt ? Date.parse(incident.dibnetSubmittedAt) : null;
  const forensicUntilMs = (reportedMs || nowMs) + DFARS_FORENSIC_RETENTION_DAYS * 86400 * 1000;

  const overdue72h = reportedMs === null ? nowMs > deadlineMs : reportedMs > deadlineMs;
  const hoursRemaining = reportedMs === null ? Math.floor((deadlineMs - nowMs) / 3600000) : 0;

  return {
    slaHours: DFARS_INCIDENT_SLA_HOURS,
    deadlineAt: new Date(deadlineMs).toISOString(),
    overdue72h,
    hoursRemaining,
    forensicPreservationDays: DFARS_FORENSIC_RETENTION_DAYS,
    forensicPreserveUntil: new Date(forensicUntilMs).toISOString(),
    requiresMediumAssuranceCert: true,
    dibnetReady: Boolean(incident.mediumAssuranceCertVerified && incident.forensicImagesPreserved),
  };
}

function evaluateSubcontractorFlowdown(sub, nowMs = Date.now()) {
  const issues = [];
  const cage = validateCageCode(sub.cageCode);
  if (!cage.valid) issues.push(cage.code);
  const uei = validateSamUei(sub.samUei);
  if (!uei.valid) issues.push(uei.code);
  if (!sub.dfars7012FlowdownAccepted) issues.push('DFARS_7012_FLOWDOWN_MISSING');
  if (!sub.dfars7021FlowdownAccepted) issues.push('DFARS_7021_FLOWDOWN_MISSING');
  if (sub.handlesCui && sub.certifiedLevel === 'LEVEL_1') {
    issues.push('SUBCONTRACTOR_LEVEL_INSUFFICIENT_FOR_CUI');
  }
  if (sub.handlesCui && Number(sub.sprsScore) < 88) {
    issues.push('SUBCONTRACTOR_SPRS_BELOW_THRESHOLD');
  }
  if (sub.certExpiresAt && Date.parse(sub.certExpiresAt) < nowMs) {
    issues.push('SUBCONTRACTOR_CERT_EXPIRED');
  }
  if (sub.status !== 'VERIFIED') {
    issues.push('SUBCONTRACTOR_UNVERIFIED');
  }
  return {
    compliant: issues.length === 0,
    issues,
  };
}

module.exports = {
  NIST_FAMILIES,
  CONTROL_CATALOG,
  CONTROL_BY_ID,
  MAX_SPRS_SCORE,
  MIN_SPRS_SCORE,
  TOTAL_SPRS_WEIGHT,
  CONDITIONAL_MIN_MET_COUNT,
  POAM_MAX_DAYS,
  DFARS_INCIDENT_SLA_HOURS,
  DFARS_FORENSIC_RETENTION_DAYS,
  ALLOWED_CMMC_LEVELS,
  ALLOWED_BRANCHES,
  ALLOWED_ASSET_SCOPES,
  validateCageCode,
  validateSamUei,
  lintEnclaveSsp,
  createInitialControlStates,
  calculateSprsScore,
  compileOscalSsp,
  evaluateDfarsIncidentSla,
  evaluateSubcontractorFlowdown,
};
