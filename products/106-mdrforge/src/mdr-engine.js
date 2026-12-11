'use strict';

const EU_EEA_PREFIXES = new Set([
  'AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR', 'DE', 'GR', 'EL',
  'HU', 'IE', 'IT', 'LV', 'LT', 'LU', 'MT', 'NL', 'PL', 'PT', 'RO', 'SK', 'SI',
  'ES', 'SE', 'NO', 'IS', 'LI', 'CH', 'TR', 'XI',
]);

const REGULATORY_CONTROL_CATALOG = [
  // EU MDR Annex I GSPR & Core Articles
  { code: 'MDR-GSPR-1', framework: 'EU_MDR', section: 'Annex I §1', title: 'General Safety & Performance Requirements — Benefit-Risk Profile', nonWaivable: true },
  { code: 'MDR-GSPR-3', framework: 'EU_MDR', section: 'Annex I §3', title: 'Continuous Risk Management System throughout Device Lifecycle', nonWaivable: false },
  { code: 'MDR-GSPR-14', framework: 'EU_MDR', section: 'Annex I §14', title: 'Electromagnetic Compatibility, Electrical Safety & Interoperability (IEC 60601)', nonWaivable: false },
  { code: 'MDR-GSPR-17-1', framework: 'EU_MDR', section: 'Annex I §17.1', title: 'Software Repeatability, Reliability & Performance Verification', nonWaivable: false },
  { code: 'MDR-GSPR-17-2', framework: 'EU_MDR', section: 'Annex I §17.2', title: 'IT Security, Unauthorized Access Protection & Minimum Hardware Specs', nonWaivable: false },
  { code: 'MDR-GSPR-23-IFU', framework: 'EU_MDR', section: 'Annex I §23', title: 'Labeling, Symbols (ISO 15223-1), eIFU & UDI Carrier Placement', nonWaivable: false },
  { code: 'MDR-ART10-QMS', framework: 'EU_MDR', section: 'Art. 10(9)', title: 'ISO 13485 Quality Management System & Technical Documentation Retention', nonWaivable: false },
  { code: 'MDR-ART15-PRRC', framework: 'EU_MDR', section: 'Art. 15', title: 'Person Responsible for Regulatory Compliance (PRRC) Designation & Sign-Off', nonWaivable: true },
  { code: 'MDR-ART27-UDI', framework: 'EU_MDR', section: 'Art. 27-29', title: 'GS1 UDI-DI / Basic UDI-DI Assignment & EUDAMED Device Registration', nonWaivable: true },
  { code: 'MDR-ART61-CER', framework: 'EU_MDR', section: 'Art. 61 / Annex XIV', title: 'Clinical Evaluation Plan (CEP), CER & Post-Market Clinical Follow-Up (PMCF)', nonWaivable: false },
  { code: 'MDR-ART86-PSUR', framework: 'EU_MDR', section: 'Art. 83-86', title: 'Post-Market Surveillance (PMS) System & Periodic Safety Update Report (PSUR)', nonWaivable: false },
  { code: 'MDR-ART87-VIG', framework: 'EU_MDR', section: 'Art. 87-89', title: 'Serious Incident Vigilance Reporting (2d/10d/15d) & FSCA Coordination', nonWaivable: true },
  // ISO 14971 Risk Management
  { code: 'ISO14971-RMF', framework: 'ISO_14971', section: 'Clause 4-9', title: 'ISO 14971:2019 Risk Management Plan, Hazard FMEA & Residual Risk Evaluation', nonWaivable: true },
  { code: 'ISO14971-BRA', framework: 'ISO_14971', section: 'Clause 7.4', title: 'Overall Residual Risk & Benefit-Risk Ratio Determination', nonWaivable: false },
  { code: 'ISO14971-PROD', framework: 'ISO_14971', section: 'Clause 10', title: 'Production & Post-Production Information Feedback Loop into Risk File', nonWaivable: false },
  // IEC 62304 Medical Device Software Lifecycle
  { code: 'IEC62304-5-1', framework: 'IEC_62304', section: 'Clause 5.1-5.3', title: 'Software Development Plan, SRS & Software Architecture Specification', nonWaivable: true },
  { code: 'IEC62304-5-6', framework: 'IEC_62304', section: 'Clause 5.6-5.8', title: 'Software Integration, System Verification & Release Traceability Matrix', nonWaivable: false },
  { code: 'IEC62304-8-1-SOUP', framework: 'IEC_62304', section: 'Clause 8.1.2', title: 'SOUP / SBOM Inventory, Anomaly List & Known Vulnerability Evaluation', nonWaivable: false },
  // FDA 510(k) / QMSR (21 CFR Part 820) & Section 524B Cyber
  { code: 'QMSR-820-DHF', framework: 'FDA_QMSR', section: '21 CFR 820 / ISO 13485 §7.3', title: 'Design History File (DHF), Design Controls & Device Master Record (DMR)', nonWaivable: true },
  { code: 'QMSR-820-CAPA', framework: 'FDA_QMSR', section: '21 CFR 820 / §8.5.2', title: 'Complaint Handling, MDR (21 CFR 803) & CAPA Effectiveness Verification', nonWaivable: false },
  { code: 'QMSR-820-PURCH', framework: 'FDA_QMSR', section: '21 CFR 820 / §7.4', title: 'Critical Supplier Qualification, Contract Manufacturer & Audit Controls', nonWaivable: false },
  { code: 'FDA-510K-ESTAR', framework: 'FDA_510K', section: '21 CFR 807.87', title: 'Substantial Equivalence Predicate Comparison & eSTAR Technical Package', nonWaivable: false },
  { code: 'FDA-CYBER-524B', framework: 'FDA_524B', section: 'FD&C Act §524B', title: 'Cyber Device Threat Model, SBOM & Coordinated Vulnerability Disclosure Plan', nonWaivable: false },
  { code: 'IEC62366-USE', framework: 'IEC_62366', section: 'IEC 62366-1', title: 'Usability Engineering File, Use-Related Risk Analysis & Summative Study', nonWaivable: false },
];

const NON_WAIVABLE_CODES = new Set(
  REGULATORY_CONTROL_CATALOG.filter((c) => c.nonWaivable).map((c) => c.code)
);

function computeGtin14CheckDigit(first13) {
  let sum = 0;
  for (let i = 0; i < 13; i += 1) {
    const digit = Number(first13[i]);
    const weight = i % 2 === 0 ? 3 : 1;
    sum += digit * weight;
  }
  return (10 - (sum % 10)) % 10;
}

function validateUdiDi(rawUdi) {
  const cleaned = String(rawUdi || '').replace(/[\s-]/g, '');
  if (!/^\d{14}$/.test(cleaned)) {
    return { valid: false, normalized: cleaned, reason: 'GS1 UDI-DI (GTIN-14) must be exactly 14 digits' };
  }
  if (/^(\d)\1{13}$/.test(cleaned)) {
    return { valid: false, normalized: cleaned, reason: 'UDI-DI cannot consist of identical repeating digits' };
  }
  const expected = computeGtin14CheckDigit(cleaned.slice(0, 13));
  const actual = Number(cleaned[13]);
  if (expected !== actual) {
    return {
      valid: false,
      normalized: cleaned,
      expectedCheckDigit: expected,
      actualCheckDigit: actual,
      reason: `GS1 GTIN-14 Mod-10 check digit mismatch (expected ${expected}, got ${actual})`,
    };
  }
  return {
    valid: true,
    normalized: cleaned,
    packagingIndicator: cleaned[0],
    gs1CompanyPrefixSample: cleaned.slice(1, 8),
    checkDigit: actual,
    issuingAgency: 'GS1',
  };
}

function validateBasicUdiDi(rawGmn) {
  const cleaned = String(rawGmn || '').trim().toUpperCase();
  if (!/^[A-Z0-9]{6,25}$/.test(cleaned)) {
    return { valid: false, normalized: cleaned, reason: 'Basic UDI-DI (GS1 GMN) must be 6-25 uppercase alphanumeric characters' };
  }
  if (!/^\d{6,12}[A-Z0-9]+[A-Z0-9]{2}$/.test(cleaned)) {
    return { valid: false, normalized: cleaned, reason: 'Basic UDI-DI must start with numeric GS1 company prefix and end with 2-character check pair' };
  }
  return { valid: true, normalized: cleaned, checkPair: cleaned.slice(-2) };
}

function validateEudamedSrn(rawSrn) {
  const cleaned = String(rawSrn || '').trim().toUpperCase();
  const match = cleaned.match(/^([A-Z]{2})-(MF|AR|IM|PR)-(\d{9})$/);
  if (!match) {
    return { valid: false, normalized: cleaned, reason: 'EUDAMED SRN must match <CC>-<MF|AR|IM|PR>-<9 digits>' };
  }
  const [, cc, actorRole, serial] = match;
  if (!EU_EEA_PREFIXES.has(cc)) {
    return { valid: false, normalized: cleaned, reason: `Country code "${cc}" is not an authorized EU/EEA/CH/TR/XI EUDAMED prefix` };
  }
  if (/^0{9}$/.test(serial)) {
    return { valid: false, normalized: cleaned, reason: 'EUDAMED SRN serial cannot be all zeros' };
  }
  return { valid: true, normalized: cleaned, countryCode: cc, actorRole, serial };
}

function validateFdaSubmissionId(rawId) {
  const cleaned = String(rawId || '').trim().toUpperCase();
  if (/^K\d{6}$/.test(cleaned)) return { valid: true, normalized: cleaned, pathway: 'FDA_510K' };
  if (/^DEN\d{6}$/.test(cleaned)) return { valid: true, normalized: cleaned, pathway: 'FDA_DE_NOVO' };
  if (/^P\d{6}$/.test(cleaned)) return { valid: true, normalized: cleaned, pathway: 'FDA_PMA' };
  if (/^EXEMPT-[A-Z0-9]{3,12}$/.test(cleaned)) return { valid: true, normalized: cleaned, pathway: 'FDA_CLASS_I_EXEMPT' };
  return { valid: false, normalized: cleaned, reason: 'FDA submission ID must match K###### (510k), DEN###### (De Novo), P###### (PMA), or EXEMPT-XXX' };
}

function scanDeviceTextForPhi(input) {
  const text = typeof input === 'string' ? input : JSON.stringify(input || '');
  const findings = [];
  if (/\b\d{3}-\d{2}-\d{4}\b/.test(text)) {
    findings.push({ type: 'US_SSN', detail: 'Unredacted US Social Security Number pattern detected' });
  }
  if (/\b(?:MRN|PATIENT[_\s-]?ID|SUBJECT[_\s-]?MRN)\s*[:=#]?\s*[A-Z0-9-]{5,}\b/i.test(text)) {
    findings.push({ type: 'PATIENT_MRN', detail: 'Unredacted Patient Medical Record Number (MRN) detected' });
  }
  if (/\b(?:PATIENT|SUBJECT)\s+NAME\s*[:=].{2,40}\b(?:DOB|DATE OF BIRTH)\s*[:=]/i.test(text)) {
    findings.push({ type: 'PATIENT_NAME_DOB', detail: 'Patient/Subject Name paired with DOB detected' });
  }
  if (/\b(?:NHS\s*(?:NO|NUMBER)|EU[_\s-]?HEALTH[_\s-]?ID)\s*[:=#]?\s*\d{3}[-\s]?\d{3}[-\s]?\d{4}\b/i.test(text)) {
    findings.push({ type: 'NATIONAL_HEALTH_ID', detail: 'Unredacted National Health Identifier detected' });
  }
  if (/\bUNBLINDED[_\s-]?(?:ARM|COHORT|RANDOMIZATION)\s*[:=]\s*(?:ACTIVE|PLACEBO|DRUG|SHAM|CONTROL)/i.test(text)) {
    findings.push({ type: 'UNBLINDED_CLINICAL_ARM', detail: 'Unblinded clinical investigation randomization arm leak detected' });
  }
  return { clean: findings.length === 0, findings };
}

function assertNoPhiLeak(payload) {
  const scan = scanDeviceTextForPhi(payload);
  if (!scan.clean) {
    const err = new Error(`Patient PHI / Clinical Blinding leak blocked: ${scan.findings.map((f) => f.type).join(', ')}`);
    err.status = 400;
    err.code = 'PATIENT_PHI_BLOCKED';
    err.details = scan.findings;
    throw err;
  }
}

function classifyMedicalDevice(input = {}) {
  const isSamd = Boolean(input.isSamd);
  const isImplantable = Boolean(input.isImplantable);
  const isActive = Boolean(input.isActive || isSamd);
  const isLifeSustaining = Boolean(input.isLifeSustaining);
  const deathOrIrreversibleRisk = Boolean(input.deathOrIrreversibleRisk);
  const seriousDeteriorationRisk = Boolean(input.seriousDeteriorationRisk);
  const sterileOrMeasuring = Boolean(input.sterileOrMeasuring);
  const hasSoftware = Boolean(input.hasSoftware !== undefined ? input.hasSoftware : isSamd || isActive);
  const decisionImpact = String(input.diagnosticDecisionImpact || 'INFORM').toUpperCase();

  let euMdrClass = 'CLASS_I';
  let euMdrRule = 'ANNEX_VIII_RULE_1';
  let fdaClass = 'CLASS_I';
  let iec62304Class = hasSoftware ? 'CLASS_A' : 'NON_SOFTWARE';

  if (isImplantable && (isLifeSustaining || deathOrIrreversibleRisk)) {
    euMdrClass = 'CLASS_III';
    euMdrRule = 'ANNEX_VIII_RULE_8_ACTIVE_IMPLANTABLE';
    fdaClass = 'CLASS_III_PMA';
    if (hasSoftware) iec62304Class = 'CLASS_C';
  } else if (isSamd) {
    if (deathOrIrreversibleRisk || isLifeSustaining) {
      euMdrClass = 'CLASS_III';
      euMdrRule = 'ANNEX_VIII_RULE_11_A_DEATH_IRREVERSIBLE';
      fdaClass = 'CLASS_III_PMA';
      iec62304Class = 'CLASS_C';
    } else if (seriousDeteriorationRisk || decisionImpact === 'DIAGNOSE_TREAT_CRITICAL') {
      euMdrClass = 'CLASS_IIB';
      euMdrRule = 'ANNEX_VIII_RULE_11_B_SERIOUS_DETERIORATION';
      fdaClass = 'CLASS_II_510K';
      iec62304Class = 'CLASS_B';
    } else if (decisionImpact === 'DRIVE') {
      euMdrClass = 'CLASS_IIA';
      euMdrRule = 'ANNEX_VIII_RULE_11_A_DIAGNOSIS_THERAPY';
      fdaClass = 'CLASS_II_510K';
      iec62304Class = 'CLASS_B';
    } else {
      euMdrClass = 'CLASS_I';
      euMdrRule = 'ANNEX_VIII_RULE_11_OTHER_SAMD';
      fdaClass = 'CLASS_I';
      iec62304Class = 'CLASS_A';
    }
  } else if (isImplantable) {
    euMdrClass = 'CLASS_IIB';
    euMdrRule = 'ANNEX_VIII_RULE_8_IMPLANTABLE';
    fdaClass = 'CLASS_II_510K';
    if (hasSoftware) iec62304Class = 'CLASS_B';
  } else if (isLifeSustaining || deathOrIrreversibleRisk) {
    euMdrClass = 'CLASS_III';
    euMdrRule = 'ANNEX_VIII_RULE_9_LIFE_SUSTAINING';
    fdaClass = 'CLASS_III_PMA';
    if (hasSoftware) iec62304Class = 'CLASS_C';
  } else if (seriousDeteriorationRisk) {
    euMdrClass = 'CLASS_IIB';
    euMdrRule = 'ANNEX_VIII_RULE_9_POTENTIALLY_HAZARDOUS';
    fdaClass = 'CLASS_II_510K';
    if (hasSoftware) iec62304Class = 'CLASS_B';
  } else if (isActive) {
    euMdrClass = 'CLASS_IIA';
    euMdrRule = 'ANNEX_VIII_RULE_10_ACTIVE_DIAGNOSTIC';
    fdaClass = 'CLASS_II_510K';
    if (hasSoftware) iec62304Class = 'CLASS_B';
  } else if (sterileOrMeasuring) {
    euMdrClass = 'CLASS_IR_IS_IM';
    euMdrRule = 'ANNEX_VIII_RULE_1_STERILE_MEASURING';
    fdaClass = 'CLASS_I';
  }

  const notifiedBodyRequired = euMdrClass !== 'CLASS_I';
  const psurCadenceMonths =
    euMdrClass === 'CLASS_III' || euMdrClass === 'CLASS_IIB'
      ? 12
      : euMdrClass === 'CLASS_IIA'
        ? 24
        : 0;
  const retentionYears = isImplantable ? 15 : 10;
  const sscpRequired = euMdrClass === 'CLASS_III' || isImplantable;
  const requiredAnnexes =
    euMdrClass === 'CLASS_I'
      ? ['ANNEX_I_GSPR', 'ANNEX_II_TECH_FILE', 'ANNEX_III_PMS', 'ANNEX_IV_EU_DOC']
      : ['ANNEX_I_GSPR', 'ANNEX_II_TECH_FILE', 'ANNEX_III_PMS', 'ANNEX_IV_EU_DOC', 'ANNEX_IX_QMS_NB_AUDIT', 'ANNEX_XIV_CER'];

  return {
    euMdrClass,
    euMdrRule,
    fdaClass,
    iec62304Class,
    notifiedBodyRequired,
    psurCadenceMonths,
    retentionYears,
    sscpRequired,
    isImplantable,
    isSamd,
    requiredAnnexes,
  };
}

function evaluateIso14971Risk(input = {}) {
  const clamp = (v, fallback) => {
    const n = Number(v);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(1, Math.min(5, Math.round(n)));
  };
  const preSeverity = clamp(input.preSeverity, 3);
  const preProbability = clamp(input.preProbability, 3);
  const postSeverity = clamp(input.postSeverity !== undefined ? input.postSeverity : preSeverity, preSeverity);
  const postProbability = clamp(input.postProbability !== undefined ? input.postProbability : preProbability, preProbability);

  const preScore = preSeverity * preProbability;
  const postScore = postSeverity * postProbability;

  const zoneOf = (score) => {
    if (score >= 10) return 'UNACCEPTABLE';
    if (score >= 5) return 'ALARP';
    return 'ACCEPTABLE';
  };

  const preZone = zoneOf(preScore);
  const postZone = zoneOf(postScore);
  const mitigationVerified = Boolean(input.mitigationVerified);
  const benefitRiskAccepted = Boolean(input.benefitRiskAccepted);

  const blocksRelease =
    (postZone === 'UNACCEPTABLE' && !benefitRiskAccepted) ||
    (postScore < preScore && !mitigationVerified) ||
    (postZone === 'ALARP' && !benefitRiskAccepted && !mitigationVerified);

  return {
    preSeverity,
    preProbability,
    preScore,
    preZone,
    postSeverity,
    postProbability,
    postScore,
    postZone,
    riskReductionDelta: preScore - postScore,
    mitigationVerified,
    benefitRiskAccepted,
    blocksRelease,
  };
}

function computeVigilanceClock(category, awareAtIso, nowMs = Date.now()) {
  const cat = String(category || 'OTHER_SERIOUS_INCIDENT').toUpperCase();
  let euDeadlineDays = 15;
  let fdaDeadlineDays = 30;
  let articleRef = 'EU MDR Art. 87(3) / 21 CFR 803.50';

  if (cat === 'SERIOUS_PUBLIC_HEALTH_THREAT') {
    euDeadlineDays = 2;
    fdaDeadlineDays = 5;
    articleRef = 'EU MDR Art. 87(4) / 21 CFR 803.53(a)';
  } else if (cat === 'DEATH_OR_UNANTICIPATED_SERIOUS_DETERIORATION') {
    euDeadlineDays = 10;
    fdaDeadlineDays = 5;
    articleRef = 'EU MDR Art. 87(5) / 21 CFR 803.53';
  } else if (cat === 'TREND_REPORT_ART_88') {
    euDeadlineDays = 30;
    fdaDeadlineDays = 30;
    articleRef = 'EU MDR Art. 88 Trend Reporting';
  }

  const awareMs = new Date(awareAtIso || Date.now()).getTime();
  const euDeadlineMs = awareMs + euDeadlineDays * 24 * 3600 * 1000;
  const fdaDeadlineMs = awareMs + fdaDeadlineDays * 24 * 3600 * 1000;
  const remainingEuHours = Math.floor((euDeadlineMs - nowMs) / 3600000);
  const overdueEu = nowMs > euDeadlineMs;
  const overdueFda = nowMs > fdaDeadlineMs;

  return {
    category: cat,
    articleRef,
    euDeadlineDays,
    fdaDeadlineDays,
    euDeadlineAt: new Date(euDeadlineMs).toISOString(),
    fdaDeadlineAt: new Date(fdaDeadlineMs).toISOString(),
    remainingEuHours,
    overdueEu,
    overdueFda,
  };
}

function formatCents(centsBigInt) {
  const neg = centsBigInt < 0n;
  const abs = neg ? -centsBigInt : centsBigInt;
  const dollars = abs / 100n;
  const cents = abs % 100n;
  return `${neg ? '-' : ''}$${dollars.toString()}.${cents.toString().padStart(2, '0')}`;
}

function computeRegulatoryExposure(input = {}) {
  const toBig = (n) => {
    const val = Number(n);
    if (!Number.isFinite(val) || val < 0) return 0n;
    return BigInt(Math.floor(val));
  };

  const unacceptableRisks = toBig(input.unacceptableRisks);
  const overdueVigilance = toBig(input.overdueVigilance);
  const criticalSoupOpen = toBig(input.criticalSoupOpen);
  const missingMandatoryControls = toBig(input.missingMandatoryControls);
  const affectedFieldUnits = toBig(input.affectedFieldUnits);
  const marketHoldDays = toBig(input.marketHoldDays);

  // Exact integer-cent BigInt calculation (zero IEEE-754 float drift)
  const fdaWarningAndMdrCents =
    unacceptableRisks * 8500000n + // $85,000 per unmitigated unacceptable ISO 14971 hazard
    overdueVigilance * 12500000n + // $125,000 per overdue EU MDR Art. 87 / FDA 21 CFR 803 report
    missingMandatoryControls * 4500000n; // $45,000 per unmet statutory GSPR/QMSR mandate
  const cyber524bCents = criticalSoupOpen * 7500000n; // $75,000 per unpatched critical SOUP / FDA §524B finding
  const recallFieldActionCents = affectedFieldUnits * 22500n; // $225.00 per field unit recall / FSCA logistics
  const commercialHoldCents = marketHoldDays * 4800000n; // $48,000/day EU CE / FDA market shipment hold

  const totalExposureCents =
    fdaWarningAndMdrCents + cyber524bCents + recallFieldActionCents + commercialHoldCents;

  return {
    fdaWarningAndMdrCents: fdaWarningAndMdrCents.toString(),
    cyber524bCents: cyber524bCents.toString(),
    recallFieldActionCents: recallFieldActionCents.toString(),
    commercialHoldCents: commercialHoldCents.toString(),
    totalExposureCents: totalExposureCents.toString(),
    totalExposureUsd: formatCents(totalExposureCents),
  };
}

function compileEudamedPayload(device, controls, risks, psurs, clinicals) {
  return {
    schemaVersion: 'EUDAMED-UDI-DTX-3.0.21',
    generatedAt: new Date().toISOString(),
    actor: {
      srn: device.eudamedSrn,
      manufacturerName: device.manufacturerName,
      region: device.region,
      authorizedRep: device.euAuthorizedRep || null,
      prrcName: device.prrcName,
    },
    device: {
      deviceId: device.id,
      tradeName: device.name,
      modelVersion: device.version,
      basicUdiDi: device.basicUdiDi,
      udiDi: device.udiDi,
      emdnCode: device.emdnCode || 'W020501',
      euMdrClass: device.classification.euMdrClass,
      euMdrRule: device.classification.euMdrRule,
      isImplantable: device.classification.isImplantable,
      isSamd: device.classification.isSamd,
      notifiedBodyId: device.notifiedBodyId || null,
      retentionYears: device.classification.retentionYears,
    },
    conformitySummary: {
      totalControls: controls.length,
      implementedControls: controls.filter((c) => c.status === 'IMPLEMENTED').length,
      waivedControls: controls.filter((c) => c.status === 'WAIVED').length,
      hazardCount: risks.length,
      unacceptableResidualRisks: risks.filter((r) => r.assessment.blocksRelease).length,
      latestPsurId: psurs.length > 0 ? psurs[0].id : null,
      latestCerId: clinicals.length > 0 ? clinicals[0].id : null,
      techFileCertToken: device.techFileCert ? device.techFileCert.token : null,
    },
  };
}

function compileFda510kSummary(device, controls, risks, softwareReleases, clinicals) {
  return {
    schemaVersion: 'FDA-CDRH-ESTAR-5.2',
    generatedAt: new Date().toISOString(),
    submission: {
      fdaSubmissionId: device.fdaSubmissionId,
      fdaClass: device.classification.fdaClass,
      iec62304Class: device.classification.iec62304Class,
      predicateDevice: device.predicateDevice || 'K213490 (Cleared Predicate)',
      productCode: device.fdaProductCode || 'DPS',
      deviceName: device.name,
      udiDi: device.udiDi,
    },
    cyberDevice524B: {
      isCyberDevice: Boolean(device.classification.isSamd || device.classification.iec62304Class !== 'NON_SOFTWARE'),
      softwareReleaseCount: softwareReleases.length,
      certifiedSoftwareReleases: softwareReleases.filter((s) => s.status === 'CERTIFIED').length,
      openCriticalSoupCount: softwareReleases.reduce(
        (acc, r) => acc + (r.soupComponents || []).filter((c) => c.criticalCveOpen && !c.mitigated).length,
        0
      ),
    },
    qmsrAndRiskSummary: {
      qmsrControlsImplemented: controls.filter((c) => c.status === 'IMPLEMENTED').length,
      totalControls: controls.length,
      iso14971HazardsEvaluated: risks.length,
      clinicalPredicateEvaluations: clinicals.length,
    },
  };
}

module.exports = {
  REGULATORY_CONTROL_CATALOG,
  NON_WAIVABLE_CODES,
  computeGtin14CheckDigit,
  validateUdiDi,
  validateBasicUdiDi,
  validateEudamedSrn,
  validateFdaSubmissionId,
  scanDeviceTextForPhi,
  assertNoPhiLeak,
  classifyMedicalDevice,
  evaluateIso14971Risk,
  computeVigilanceClock,
  computeRegulatoryExposure,
  compileEudamedPayload,
  compileFda510kSummary,
  formatCents,
};
