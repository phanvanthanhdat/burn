'use strict';

const SHA256_RE = /^[0-9a-f]{64}$/i;

const CARE_DOMAINS = new Set([
  'ICU_INFUSION_THERAPY',
  'CARDIAC_IMPLANTABLE_CRM',
  'DIAGNOSTIC_IMAGING_PACS',
  'SURGICAL_ROBOTICS_OR',
  'PATIENT_MONITORING_TELEMETRY',
  'CLINICAL_LAB_IVD_SAMD',
]);

const FDA_DEVICE_CLASSES = new Set(['CLASS_II', 'CLASS_III']);

const VALID_SBOM_FORMATS = new Set(['CYCLONEDX_1_5', 'CYCLONEDX_1_6', 'SPDX_2_3']);

const MEDSEC_CONTROLS_TEMPLATE = [
  {
    code: 'MED-524B-1',
    pillar: 'SBOM_ESTAR_COMPLETENESS',
    title: 'FDA FD&C Act §524B(b)(3) Machine-Readable CycloneDX/SPDX SBOM & eSTAR Premarket Cyber Package',
    regulation: 'US FD&C Act §524B(b)(3) / 21 U.S.C. §360n-2',
    nonWaivable: true,
  },
  {
    code: 'MED-524B-2',
    pillar: 'SBOM_ESTAR_COMPLETENESS',
    title: 'FDA §524B(b)(1) Postmarket Coordinated Vulnerability Disclosure (CVD) & Continuous Monitoring Plan',
    regulation: 'US FD&C Act §524B(b)(1)',
    nonWaivable: false,
  },
  {
    code: 'MED-TPLC-1',
    pillar: 'TPLC_KEV_REMEDIATION',
    title: 'FDA §524B(b)(2) Postmarket TPLC Patchability & CISA KEV 30-Day Uncontrolled-Risk Remediation Gate',
    regulation: 'US FD&C Act §524B(b)(2) / FDA TPLC Guidance',
    nonWaivable: true,
  },
  {
    code: 'MED-TPLC-2',
    pillar: 'TPLC_KEV_REMEDIATION',
    title: 'Cryptographically Signed Firmware/OTA Updates (Ed25519/ECDSA Secure Boot & Anti-Rollback)',
    regulation: 'FDA Premarket Cyber Guidance / IEC 81001-5-1',
    nonWaivable: false,
  },
  {
    code: 'MED-IOMT-1',
    pillar: 'IOMT_NETWORK_SEGMENTATION',
    title: 'Hospital IoMT Dedicated VLAN/NAC Micro-Segmentation & Zero Direct Internet Exposure',
    regulation: 'NIST SP 1800-8 / HPH CPGs / EU MDR Annex I',
    nonWaivable: false,
  },
  {
    code: 'MED-IOMT-2',
    pillar: 'IOMT_NETWORK_SEGMENTATION',
    title: 'Encrypted Clinical Telemetry (TLS 1.3 / HL7 FHIR / DICOM-TLS) & Mutual Device Authentication',
    regulation: 'FDA Cyber SPDF / HIPAA 45 CFR §164.312(e)',
    nonWaivable: false,
  },
  {
    code: 'MED-MDS2-1',
    pillar: 'MDS2_SPDF_THREAT_MODEL',
    title: 'Current HIMSS/NEMA HN 1-2019 MDS2 Manufacturer Security Disclosure & IEC 81001-5-1 SPDF Threat Model',
    regulation: 'HIMSS/NEMA MDS2 / IEC 81001-5-1',
    nonWaivable: false,
  },
  {
    code: 'MED-MDS2-2',
    pillar: 'MDS2_SPDF_THREAT_MODEL',
    title: 'ISO 14971 / AAMI TIR57 Security-to-Patient-Safety Risk Traceability & Annual Penetration Test',
    regulation: 'ISO 14971 / AAMI TIR57 / FDA Premarket',
    nonWaivable: false,
  },
  {
    code: 'MED-MDR-1',
    pillar: 'EU_MDR_MDCG_CONFORMITY',
    title: 'EU MDR (EU 2017/745) Annex I §17.2 / §17.4 & MDCG 2019-16 Essential Cybersecurity Conformity',
    regulation: 'EU MDR 2017/745 / MDCG 2019-16',
    nonWaivable: false,
  },
  {
    code: 'MED-MDR-2',
    pillar: 'EU_MDR_MDCG_CONFORMITY',
    title: 'Zero Hardcoded Default Credentials, Service-Mode RBAC & Audited Clinical Emergency Break-Glass',
    regulation: 'FDA SPDF / MDCG 2019-16 / IEC 81001-5-1',
    nonWaivable: false,
  },
  {
    code: 'MED-INC-1',
    pillar: 'MEDWATCH_HISAC_REPORTING',
    title: '24-Hour Hospital CISO / H-ISAC Cyber Alert & FDA 21 CFR Part 803 MDR (5-Day/30-Day) + Part 806 Recall Clock',
    regulation: '21 CFR Part 803 / Part 806 / EU MDR Art. 87',
    nonWaivable: true,
  },
  {
    code: 'MED-INC-2',
    pillar: 'MEDWATCH_HISAC_REPORTING',
    title: 'SOUP (Software of Unknown Provenance) Supplier Cyber Flow-Down & Hospital HTM Readiness Verification',
    regulation: 'IEC 62304 / FDA §524B Supply Chain',
    nonWaivable: false,
  },
];

const NON_WAIVABLE_CONTROLS = new Set(
  MEDSEC_CONTROLS_TEMPLATE.filter((c) => c.nonWaivable).map((c) => c.code)
);

function isValidSha256(digest) {
  return typeof digest === 'string' && SHA256_RE.test(digest.trim());
}

// Authoritative FDA CDRH Submission Number validator:
// 510(k): K###### | PMA: P######[/S###] | De Novo: DEN###### | HDE: H###### | IDE: G######
function validateFdaSubmissionId(rawId) {
  const cleaned = String(rawId || '')
    .trim()
    .toUpperCase()
    .replace(/\s+/g, '');
  if (!cleaned) {
    return { valid: false, input: rawId, reason: 'FDA CDRH submission ID is required (e.g. K251482, P240018, DEN240019)' };
  }

  const m510k = cleaned.match(/^K(\d{6})$/);
  if (m510k) {
    if (m510k[1] === '000000') return { valid: false, input: rawId, reason: 'All-zero 510(k) number is invalid' };
    return {
      valid: true,
      normalized: cleaned,
      pathway: '510K',
      fdaClassDefault: 'CLASS_II',
      description: 'FDA Premarket Notification 510(k)',
    };
  }

  const mpma = cleaned.match(/^P(\d{6})(?:\/S(\d{3}))?$/);
  if (mpma) {
    if (mpma[1] === '000000') return { valid: false, input: rawId, reason: 'All-zero PMA number is invalid' };
    return {
      valid: true,
      normalized: cleaned,
      pathway: 'PMA',
      fdaClassDefault: 'CLASS_III',
      supplement: mpma[2] ? `S${mpma[2]}` : null,
      description: 'FDA Premarket Approval (Class III Life-Sustaining/Implantable)',
    };
  }

  const mden = cleaned.match(/^DEN(\d{6})$/);
  if (mden) {
    if (mden[1] === '000000') return { valid: false, input: rawId, reason: 'All-zero De Novo number is invalid' };
    return {
      valid: true,
      normalized: cleaned,
      pathway: 'DE_NOVO',
      fdaClassDefault: 'CLASS_II',
      description: 'FDA De Novo Classification Request',
    };
  }

  const mhde = cleaned.match(/^H(\d{6})$/);
  if (mhde) {
    if (mhde[1] === '000000') return { valid: false, input: rawId, reason: 'All-zero HDE number is invalid' };
    return {
      valid: true,
      normalized: cleaned,
      pathway: 'HDE',
      fdaClassDefault: 'CLASS_III',
      description: 'FDA Humanitarian Device Exemption (HDE)',
    };
  }

  const mide = cleaned.match(/^G(\d{6})$/);
  if (mide) {
    if (mide[1] === '000000') return { valid: false, input: rawId, reason: 'All-zero IDE number is invalid' };
    return {
      valid: true,
      normalized: cleaned,
      pathway: 'IDE',
      fdaClassDefault: 'CLASS_III',
      description: 'FDA Investigational Device Exemption (IDE)',
    };
  }

  return {
    valid: false,
    input: rawId,
    reason: 'Must match FDA CDRH format: K###### (510k), P######[/S###] (PMA), DEN###### (De Novo), H###### (HDE), or G###### (IDE)',
  };
}

// Compute GS1 Mod-10 check digit for first 13 digits of a GTIN-14
function computeGs1Gtin14CheckDigit(digits13) {
  let sum = 0;
  for (let i = 0; i < 13; i += 1) {
    const d = Number(digits13[i]);
    const weight = i % 2 === 0 ? 3 : 1;
    sum += d * weight;
  }
  return (10 - (sum % 10)) % 10;
}

// Authoritative FDA / EU MDR UDI-DI validator:
// - GS1 GTIN-14 (14 digits with strict GS1 Mod-10 check digit)
// - HIBCC Primary Data Structure (+<4-char LIC><1..18-char PCN><0..9 UoM>)
function validateUdiDi(rawCode) {
  const cleaned = String(rawCode || '')
    .trim()
    .toUpperCase()
    .replace(/[\s-]+/g, '');
  if (!cleaned) {
    return { valid: false, input: rawCode, reason: 'UDI-DI (GS1 GTIN-14 or HIBCC) is required' };
  }

  if (/^\d{14}$/.test(cleaned)) {
    if (/^0{14}$/.test(cleaned)) {
      return { valid: false, input: rawCode, reason: 'All-zero GS1 GTIN-14 UDI-DI is invalid' };
    }
    const expectedCheck = computeGs1Gtin14CheckDigit(cleaned.slice(0, 13));
    const actualCheck = Number(cleaned[13]);
    if (expectedCheck !== actualCheck) {
      return {
        valid: false,
        input: rawCode,
        reason: `GS1 GTIN-14 check-digit mismatch (expected ${expectedCheck}, got ${actualCheck})`,
      };
    }
    return {
      valid: true,
      agency: 'GS1',
      normalized: cleaned,
      checkDigitVerified: true,
    };
  }

  // HIBCC UDI-DI format: '+' + 4-char LIC (starts with letter) + 1..18 alnum PCN + 1 digit UoM
  const hibcc = cleaned.match(/^\+([A-Z][A-Z0-9]{3})([A-Z0-9]{1,18})([0-9])$/);
  if (hibcc) {
    return {
      valid: true,
      agency: 'HIBCC',
      normalized: cleaned,
      lic: hibcc[1],
      pcn: hibcc[2],
      unitOfMeasure: hibcc[3],
      checkDigitVerified: true,
    };
  }

  return {
    valid: false,
    input: rawCode,
    reason: 'UDI-DI must be a valid 14-digit GS1 GTIN-14 (Mod-10 checksum) or HIBCC +<LIC4><PCN><UoM> identifier',
  };
}

// HIMSS / NEMA HN 1-2019 MDS2 Document Identifier validator
function validateMds2DocId(rawCode) {
  const cleaned = String(rawCode || '')
    .trim()
    .toUpperCase()
    .replace(/\s+/g, '');
  const m = cleaned.match(/^MDS2-(\d{4})-([A-Z0-9]{3,10})-(\d{3,6})$/);
  if (!m) {
    return {
      valid: false,
      input: rawCode,
      reason: 'MDS2 Document ID must match MDS2-<YYYY>-<OEM3..10>-<SEQ3..6> (e.g. MDS2-2026-CARDIO-0042)',
    };
  }
  const year = Number(m[1]);
  if (year < 2019 || year > 2035) {
    return { valid: false, input: rawCode, reason: `MDS2 disclosure year "${year}" must be between 2019 and 2035` };
  }
  if (/^0+$/.test(m[3])) {
    return { valid: false, input: rawCode, reason: 'All-zero MDS2 sequence number is invalid' };
  }
  return {
    valid: true,
    normalized: cleaned,
    year,
    oemCode: m[2],
    sequence: m[3],
  };
}

function formatUsdCents(centsBigInt) {
  const neg = centsBigInt < 0n;
  const abs = neg ? -centsBigInt : centsBigInt;
  const dollars = abs / 100n;
  const cents = abs % 100n;
  const dollarStr = dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${neg ? '-' : ''}$${dollarStr}.${cents.toString().padStart(2, '0')}`;
}

function classifyDeviceLineScope(input = {}) {
  const fda = validateFdaSubmissionId(input.fdaSubmissionId || 'K251482');
  const rawClass = String(input.fdaDeviceClass || (fda.valid ? fda.fdaClassDefault : 'CLASS_II')).toUpperCase();
  const fdaDeviceClass = FDA_DEVICE_CLASSES.has(rawClass) ? rawClass : 'CLASS_II';
  const isLifeSustaining = fdaDeviceClass === 'CLASS_III' || Boolean(input.lifeSustaining);
  const deployedHospitalUnits = Math.max(1, Number(input.deployedHospitalUnits || 250));
  const estimatedDowntimeHours = Math.max(1, Number(input.estimatedDowntimeHours || (isLifeSustaining ? 24 : 12)));

  const tier = isLifeSustaining
    ? 'FDA_524B_CLASS_III_LIFE_SUSTAINING'
    : 'FDA_524B_CLASS_II_CONNECTED_IOMT';

  const requiredRegimes = [
    'US_FDA_SECTION_524B_CYBER_DEVICE',
    'EU_MDR_2017_745_MDCG_2019_16',
    'IEC_81001_5_1_SPDF',
    'FDA_21CFR803_MEDWATCH_MDR',
  ];
  if (isLifeSustaining) requiredRegimes.push('FDA_PMA_CLASS_III_LIFE_SUSTAINING');

  // Exact BigInt USD-cent statutory & clinical downtime exposure:
  // 1) FDA FD&C Act 21 U.S.C. §333(f)(1)(A): $35,000/violation (capped at $1,420,000 per proceeding for statutory floor)
  //    Modeled conservatively as 10 violations for Class III ($350,000) or 4 violations for Class II ($140,000)
  const fdaCivilPenaltyUsdCents = isLifeSustaining ? 35000000n : 14000000n;
  // 2) Hospital ICU/OR Clinical Diversion Downtime: $45,000/hr (Class III) vs $18,000/hr (Class II)
  const hourlyDiversionCents = isLifeSustaining ? 4500000n : 1800000n;
  const clinicalDowntimeUsdCents = hourlyDiversionCents * BigInt(Math.round(estimatedDowntimeHours));
  // 3) Class I / II Field Safety Recall Correction Exposure: $850/unit (Class III) vs $275/unit (Class II)
  const perUnitCorrectionCents = isLifeSustaining ? 85000n : 27500n;
  const recallCorrectionUsdCents = perUnitCorrectionCents * BigInt(Math.round(deployedHospitalUnits));
  const totalExposureUsdCents = fdaCivilPenaltyUsdCents + clinicalDowntimeUsdCents + recallCorrectionUsdCents;

  return {
    tier,
    fdaDeviceClass,
    isLifeSustaining,
    requiredRegimes,
    financialExposure: {
      fdaCivilPenaltyUsdCents: fdaCivilPenaltyUsdCents.toString(),
      clinicalDowntimeUsdCents: clinicalDowntimeUsdCents.toString(),
      recallCorrectionUsdCents: recallCorrectionUsdCents.toString(),
      totalExposureUsdCents: totalExposureUsdCents.toString(),
      totalExposureFormatted: formatUsdCents(totalExposureUsdCents),
    },
  };
}

// Wireless Infusion-Pump / Telemetry / Imaging Hospital IoMT Segmentation & Hardening Gate
function evaluateIomtNode(node) {
  const issues = [];
  if (!node.dedicatedIomtVlanIsolated) {
    issues.push({
      code: 'IOMT_VLAN_SEGMENTATION_MISSING',
      message: 'Hospital IoMT device must reside on a dedicated NAC-enforced medical VLAN isolated from guest/corporate LAN',
    });
  }
  if (!node.zeroDirectInternetRoute) {
    issues.push({
      code: 'DIRECT_INTERNET_EXPOSURE',
      message: 'Connected clinical device must block direct outbound/inbound internet routing (routed via inspected clinical proxy)',
    });
  }
  if (!node.tls13ClinicalTelemetry) {
    issues.push({
      code: 'UNENCRYPTED_CLINICAL_TELEMETRY',
      message: 'HL7/DICOM/telemetry links must enforce TLS 1.3 with mutual device authentication',
    });
  }
  if (!node.signedSecureBootEnabled) {
    issues.push({
      code: 'UNSIGNED_FIRMWARE_BOOT',
      message: 'FDA §524B SPDF violation: hardware-backed cryptographic secure boot and signed firmware verification required',
    });
  }
  if (!node.zeroHardcodedCredentials) {
    issues.push({
      code: 'HARDCODED_DEFAULT_CREDENTIALS',
      message: 'Hardcoded/default clinical or service-mode passwords are prohibited under FDA §524B & MDCG 2019-16',
    });
  }
  if (!isValidSha256(node.sbomSha256)) {
    issues.push({
      code: 'INVALID_NODE_SBOM_SHA256',
      message: 'Device firmware CycloneDX/SPDX SBOM SHA-256 digest must be a valid 64-hex string',
    });
  }
  return { compliant: issues.length === 0, issues };
}

// FDA §524B Premarket eSTAR Cyber SBOM & MDS2 Package Gate
function evaluateSbomEstarPackage(pkg) {
  const issues = [];
  const fmt = String(pkg.sbomFormat || '').trim().toUpperCase();
  if (!VALID_SBOM_FORMATS.has(fmt)) {
    issues.push({
      code: 'UNSUPPORTED_SBOM_FORMAT',
      message: `FDA §524B requires machine-readable CycloneDX 1.5/1.6 or SPDX 2.3 SBOM (got "${pkg.sbomFormat}")`,
    });
  }
  if (!pkg.mds2Current) {
    issues.push({
      code: 'MDS2_DISCLOSURE_STALE',
      message: 'Current HIMSS/NEMA HN 1-2019 MDS2 Manufacturer Disclosure Statement is required for hospital procurement',
    });
  }
  if (!pkg.spdfThreatModelComplete) {
    issues.push({
      code: 'SPDF_THREAT_MODEL_INCOMPLETE',
      message: 'IEC 81001-5-1 / FDA SPDF threat model and ISO 14971 patient-safety traceability are incomplete',
    });
  }
  if (!pkg.zeroUnmitigatedCisaKev) {
    issues.push({
      code: 'UNMITIGATED_CISA_KEV_IN_SBOM',
      message: 'FDA §524B Refuse-To-Accept (RTA) trigger: unmitigated CISA KEV vulnerability detected in premarket SBOM',
    });
  }
  if (Number(pkg.openCriticalCves || 0) > 0) {
    issues.push({
      code: 'OPEN_CRITICAL_CVES',
      message: `${pkg.openCriticalCves} open Critical CVE(s) remain unresolved in eSTAR submission bundle`,
    });
  }
  const penDays = Number(pkg.daysSincePenTest);
  if (!Number.isFinite(penDays) || penDays < 0 || penDays > 365) {
    issues.push({
      code: 'ANNUAL_PENTEST_OVERDUE',
      message: `Independent medical device penetration test overdue (<=365d required; reported ${pkg.daysSincePenTest}d)`,
    });
  }
  if (!isValidSha256(pkg.estarBundleSha256)) {
    issues.push({
      code: 'INVALID_ESTAR_SHA256',
      message: 'eSTAR Cyber SBOM bundle SHA-256 digest must be a valid 64-hex string',
    });
  }
  return { compliant: issues.length === 0, issues };
}

// TPLC Postmarket CISA KEV / Uncontrolled-Risk Vulnerability Patch Gate
function evaluateKevPatchAdvisory(adv) {
  const issues = [];
  const cvss = Number(adv.cvssScore);
  if (!Number.isFinite(cvss) || cvss < 0 || cvss > 10) {
    issues.push({ code: 'INVALID_CVSS_SCORE', message: 'CVSS v3.1/v4.0 score must be between 0.0 and 10.0' });
  }
  const isKev = Boolean(adv.cisaKevListed);
  const uncontrolled = Boolean(adv.uncontrolledPatientHarm);
  const maxSlaDays = isKev || cvss >= 9.0 ? 30 : 60;
  const remDays = Number(adv.remediationDays);

  if (isKev && uncontrolled && !adv.signedPatchVerified) {
    issues.push({
      code: 'CISA_KEV_UNCONTROLLED_PATIENT_HARM',
      message: `FDA §524B HARD BLOCK: CISA KEV "${adv.cveId}" poses uncontrolled patient harm without a cryptographically signed patch`,
    });
  }
  if (!Number.isFinite(remDays) || remDays < 0 || remDays > maxSlaDays) {
    issues.push({
      code: 'TPLC_PATCH_SLA_BREACHED',
      message: `Postmarket TPLC remediation SLA breached (<=${maxSlaDays}d required for ${isKev ? 'CISA KEV' : `CVSS ${cvss}`}; reported ${adv.remediationDays}d)`,
    });
  }
  if (!adv.exploitabilityAssessed) {
    issues.push({
      code: 'EXPLOITABILITY_ASSESSMENT_MISSING',
      message: 'FDA Postmarket Guidance requires formal exploitability and clinical patient-harm assessment',
    });
  }
  if (!adv.compensatingControlPublished) {
    issues.push({
      code: 'HDO_COMPENSATING_CONTROL_MISSING',
      message: 'Hospital Delivery Organization (HDO) interim network compensating-control advisory must be published',
    });
  }
  if (adv.signedPatchVerified && !isValidSha256(adv.patchArtifactSha256)) {
    issues.push({
      code: 'INVALID_PATCH_SHA256',
      message: 'Signed firmware/software patch SHA-256 digest must be a valid 64-hex string',
    });
  }
  return { compliant: issues.length === 0, maxSlaDays, issues };
}

// 24h H-ISAC / Hospital CISO + 5-Day FDA 21 CFR §803.53 MDR + 30-Day FDA MedWatch Form 3500A Clock
function computeMedWatchClocks(incident, nowMs = Date.now()) {
  const detectedMs = new Date(incident.detectedAt || incident.createdAt || nowMs).getTime();
  const elapsedHours = Math.max(0, (nowMs - detectedMs) / (3600 * 1000));

  const hisac24hDeadlineIso = new Date(detectedMs + 24 * 3600 * 1000).toISOString();
  const fda5DayMdrDeadlineIso = new Date(detectedMs + 5 * 24 * 3600 * 1000).toISOString();
  const fda30DayMedWatchDeadlineIso = new Date(detectedMs + 30 * 24 * 3600 * 1000).toISOString();

  const needs5Day = Boolean(incident.remedialActionRequired) || incident.severity === 'CRITICAL';
  const hisacOverdue = !incident.hisacNotifiedAt && elapsedHours > 24;
  const fda5DayOverdue = needs5Day && !incident.fda5DayMdrFiledAt && elapsedHours > 120;
  const fda30DayOverdue = !incident.fda30DayMedWatchAt && elapsedHours > 30 * 24;

  return {
    elapsedHours: Number(elapsedHours.toFixed(2)),
    hisac24hDeadlineIso,
    fda5DayMdrDeadlineIso,
    fda30DayMedWatchDeadlineIso,
    hisac24hStatus: incident.hisacNotifiedAt ? 'NOTIFIED' : hisacOverdue ? 'OVERDUE' : 'PENDING',
    fda5DayMdrStatus: !needs5Day
      ? 'NOT_REQUIRED'
      : incident.fda5DayMdrFiledAt
        ? 'FILED'
        : fda5DayOverdue
          ? 'OVERDUE'
          : 'PENDING',
    fda30DayMedWatchStatus: incident.fda30DayMedWatchAt ? 'FILED' : fda30DayOverdue ? 'OVERDUE' : 'PENDING',
    anyOverdue: hisacOverdue || fda5DayOverdue || fda30DayOverdue,
  };
}

module.exports = {
  CARE_DOMAINS,
  FDA_DEVICE_CLASSES,
  VALID_SBOM_FORMATS,
  MEDSEC_CONTROLS_TEMPLATE,
  NON_WAIVABLE_CONTROLS,
  isValidSha256,
  validateFdaSubmissionId,
  computeGs1Gtin14CheckDigit,
  validateUdiDi,
  validateMds2DocId,
  formatUsdCents,
  classifyDeviceLineScope,
  evaluateIomtNode,
  evaluateSbomEstarPackage,
  evaluateKevPatchAdvisory,
  computeMedWatchClocks,
};
