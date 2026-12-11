'use strict';

// EU Cyber Resilience Act (Regulation (EU) 2024/2847) Pure Regulatory Engine

const EU_MEMBER_STATE_AUTHORITIES = {
  DE: { name: 'Germany', csirt: 'CERT-Bund (BSI)', msa: 'BSI (Federal Office for Information Security)' },
  FR: { name: 'France', csirt: 'CERT-FR (ANSSI)', msa: 'ANSSI / DGCCRF' },
  NL: { name: 'Netherlands', csirt: 'NCSC-NL', msa: 'RDI (Dutch Authority for Digital Infrastructure)' },
  IE: { name: 'Ireland', csirt: 'CSIRT-IE (NCSC)', msa: 'NCSC Ireland / CCPC' },
  SE: { name: 'Sweden', csirt: 'CERT-SE (MSB)', msa: 'PTS / MSB' },
  ES: { name: 'Spain', csirt: 'INCIBE-CERT', msa: 'Ministerio para la Transformación Digital' },
  IT: { name: 'Italy', csirt: 'CSIRT Italia (ACN)', msa: 'ACN (National Cybersecurity Agency)' },
  FI: { name: 'Finland', csirt: 'NCSC-FI (Traficom)', msa: 'Traficom' },
  BE: { name: 'Belgium', csirt: 'CERT.be (CCB)', msa: 'Centre for Cybersecurity Belgium (CCB)' },
  AT: { name: 'Austria', csirt: 'CERT.at', msa: 'BKA / RTR' },
  PL: { name: 'Poland', csirt: 'CERT Polska (NASK)', msa: 'Ministry of Digital Affairs / UKE' },
  DK: { name: 'Denmark', csirt: 'CFCS-DK', msa: 'Danish Agency for Digital Government' },
  CZ: { name: 'Czechia', csirt: 'GovCERT.CZ (NÚKIB)', msa: 'NÚKIB' },
  PT: { name: 'Portugal', csirt: 'CERT.PT (CNCS)', msa: 'CNCS' },
  LU: { name: 'Luxembourg', csirt: 'CIRCL', msa: 'ILNAS' },
};

const EU27_CODES = new Set([
  'AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR', 'DE', 'GR', 'HU', 'IE',
  'IT', 'LV', 'LT', 'LU', 'MT', 'NL', 'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE',
]);

// Annex III Part I (Important Products — Class I)
const ANNEX_III_CLASS_I_CATEGORIES = {
  IDENTITY_MANAGEMENT_PAM: 'Identity management systems, privileged access management (PAM) & authentication software/hardware',
  BROWSERS: 'Standalone and embedded browsers',
  PASSWORD_MANAGERS: 'Password managers',
  MALWARE_DETECTION: 'Software searching for, removing, or quarantining malicious software',
  VPN_PRODUCTS: 'Products with digital elements with the function of virtual private network (VPN)',
  NETWORK_MANAGEMENT: 'Network management systems',
  SIEM_SYSTEMS: 'Security information and event management (SIEM) systems',
  BOOT_MANAGERS: 'Boot managers',
  PKI_CA_SOFTWARE: 'Public key infrastructure and digital certificate issuance software',
  PHYSICAL_VIRTUAL_NETWORK_INTERFACES: 'Physical and virtual network interfaces',
  OPERATING_SYSTEMS: 'Operating systems',
  ROUTERS_MODEMS_SWITCHES: 'Routers, modems intended for internet connection, and switches',
  MICROPROCESSORS_SECURITY: 'Microprocessors with security-related functionalities',
  MICROCONTROLLERS_SECURITY: 'Microcontrollers with security-related functionalities',
  ASIC_FPGA_SECURITY: 'Application-specific integrated circuits (ASIC) and FPGAs with security-related functionalities',
  SMART_HOME_SECURITY: 'Smart home virtual assistants, smart locks, security cameras, alarm systems & baby monitors',
  WEARABLES_HEALTH_KIDS: 'Internet-connected toys & personal wearable health/child-monitoring products',
};

// Annex III Part II (Important Products — Class II)
const ANNEX_III_CLASS_II_CATEGORIES = {
  HYPERVISORS_CONTAINER_RUNTIMES: 'Hypervisors and container runtime systems supporting virtualised execution of OS',
  FIREWALLS_IDS_IPS: 'Firewalls, intrusion detection and prevention systems (IDS/IPS)',
  TAMPER_RESISTANT_MCU_MPU: 'Tamper-resistant microprocessors and tamper-resistant microcontrollers',
};

// Annex IV (Critical Products)
const ANNEX_IV_CRITICAL_CATEGORIES = {
  HARDWARE_SECURITY_BOXES_HSM: 'Hardware devices with security boxes (HSMs / cryptographic hardware modules)',
  SMART_METER_GATEWAYS: 'Smart meter gateways within smart metering systems & advanced security crypto devices',
  SMARTCARDS_SECURE_ELEMENTS: 'Smartcards or similar devices, including secure elements',
};

// Art. 2 Statutory Exclusions (Sectoral EU Legislation)
const ART2_EXCLUSION_REGIMES = {
  NONE: 'In scope of EU Cyber Resilience Act (2024/2847)',
  MDR_IVDR_MEDICAL: 'Excluded under Art. 2(2)(a)-(b): Regulated by EU MDR (2017/745) or IVDR (2017/746)',
  UN_R155_AUTOMOTIVE: 'Excluded under Art. 2(2)(c): Regulated by Motor Vehicle Type-Approval (EU 2019/2144 / UN R155)',
  EASA_AVIATION: 'Excluded under Art. 2(3): Certified aeronautical products under EU 2018/1139 (EASA)',
  MARINE_EQUIPMENT: 'Excluded under Art. 2(4): Marine equipment under Directive 2014/90/EU',
  PURE_SAAS_NOT_RDP: 'Excluded under Art. 2(1) / Recital 12: Pure SaaS without remote data processing for a PDE (covered by NIS2)',
  NON_COMMERCIAL_OSS: 'Excluded under Art. 2(1) / Recital 18: Free and open-source software not supplied in a commercial activity',
  NATIONAL_SECURITY_DEFENCE: 'Excluded under Art. 2(7): Exclusively for national security or defence purposes',
};

// Annex I: 21 Essential Cybersecurity Requirements (13 Part I + 8 Part II)
const ANNEX_I_REQUIREMENTS = [
  // Part I — Security requirements relating to properties of products with digital elements
  { code: 'AI_P1_01', part: 'PART_I', ref: 'Annex I, Part I (2)(a)', title: 'No known exploitable vulnerabilities at market placement', critical: true },
  { code: 'AI_P1_02', part: 'PART_I', ref: 'Annex I, Part I (2)(b)', title: 'Secure-by-default configuration with factory reset option', critical: true },
  { code: 'AI_P1_03', part: 'PART_I', ref: 'Annex I, Part I (2)(c)', title: 'Security update mechanism (automatic updates w/ clear opt-out)', critical: true },
  { code: 'AI_P1_04', part: 'PART_I', ref: 'Annex I, Part I (2)(d)', title: 'Protection from unauthorized access (authN / authZ / identity)', critical: true },
  { code: 'AI_P1_05', part: 'PART_I', ref: 'Annex I, Part I (2)(e)', title: 'Confidentiality of stored, transmitted or processed data (encryption)', critical: true },
  { code: 'AI_P1_06', part: 'PART_I', ref: 'Annex I, Part I (2)(f)', title: 'Integrity of stored, transmitted or processed data, commands & config', critical: true },
  { code: 'AI_P1_07', part: 'PART_I', ref: 'Annex I, Part I (2)(g)', title: 'Data minimization (process only adequate, relevant, necessary data)', critical: false },
  { code: 'AI_P1_08', part: 'PART_I', ref: 'Annex I, Part I (2)(h)', title: 'Availability of essential/basic functions & DoS resilience', critical: true },
  { code: 'AI_P1_09', part: 'PART_I', ref: 'Annex I, Part I (2)(i)', title: 'Minimize negative impact on availability of other connected services', critical: false },
  { code: 'AI_P1_10', part: 'PART_I', ref: 'Annex I, Part I (2)(j)', title: 'Limit attack surfaces including external network & physical interfaces', critical: true },
  { code: 'AI_P1_11', part: 'PART_I', ref: 'Annex I, Part I (2)(k)', title: 'Reduce impact of incidents via exploit mitigation mechanisms', critical: false },
  { code: 'AI_P1_12', part: 'PART_I', ref: 'Annex I, Part I (2)(l)', title: 'Security-relevant activity logging & monitoring with opt-out', critical: false },
  { code: 'AI_P1_13', part: 'PART_I', ref: 'Annex I, Part I (2)(m)', title: 'Secure permanent removal of all user data & settings on disposal', critical: false },
  // Part II — Vulnerability handling requirements
  { code: 'AI_P2_01', part: 'PART_II', ref: 'Annex I, Part II (1)', title: 'Identify & document components in machine-readable SBOM (top-level)', critical: true },
  { code: 'AI_P2_02', part: 'PART_II', ref: 'Annex I, Part II (2)', title: 'Address & remediate vulnerabilities without delay via security updates', critical: true },
  { code: 'AI_P2_03', part: 'PART_II', ref: 'Annex I, Part II (3)', title: 'Apply effective and regular tests & reviews of product security', critical: false },
  { code: 'AI_P2_04', part: 'PART_II', ref: 'Annex I, Part II (4)', title: 'Publicly disclose fixed vulnerabilities with severity & remediation info', critical: false },
  { code: 'AI_P2_05', part: 'PART_II', ref: 'Annex I, Part II (5)', title: 'Enforce Coordinated Vulnerability Disclosure (CVD) policy', critical: true },
  { code: 'AI_P2_06', part: 'PART_II', ref: 'Annex I, Part II (6)', title: 'Provide single contact address for vulnerability reporting (security.txt)', critical: true },
  { code: 'AI_P2_07', part: 'PART_II', ref: 'Annex I, Part II (7)', title: 'Secure distribution of security updates separated from feature updates', critical: true },
  { code: 'AI_P2_08', part: 'PART_II', ref: 'Annex I, Part II (8)', title: 'Disseminate security updates free of charge with advisory messages', critical: true },
];

const ANNEX_I_CODES = new Set(ANNEX_I_REQUIREMENTS.map((r) => r.code));

const NON_WAIVABLE_CODES = new Set([
  'ART14_24H_ENISA_REPORTING',
  'UNPATCHED_KEV_AT_PLACEMENT',
  'CRITICAL_ANNEX_IV_NO_CERT',
  'MISSING_CE_DOC_CLASS_II',
]);

function parseBigIntNonNeg(val, fallback = 0n) {
  if (val === null || val === undefined || val === '') return fallback;
  const s = String(val).replace(/[_\s,]/g, '');
  if (!/^\d+$/.test(s)) {
    const err = new Error(`Expected non-negative integer string, got "${val}"`);
    err.status = 400;
    err.code = 'INVALID_INTEGER';
    throw err;
  }
  return BigInt(s);
}

function validateEori(rawEori) {
  const eori = String(rawEori || '').trim().toUpperCase();
  if (!/^[A-Z]{2}[A-Z0-9]{1,15}$/.test(eori)) {
    return {
      valid: false,
      eori,
      code: 'INVALID_EORI_FORMAT',
      error: 'EU EORI must start with a 2-letter Member State code followed by 1-15 alphanumeric characters',
    };
  }
  const countryCode = eori.slice(0, 2);
  if (!EU27_CODES.has(countryCode)) {
    return {
      valid: false,
      eori,
      countryCode,
      code: 'NON_EU27_EORI',
      error: `Country prefix "${countryCode}" is not an EU-27 Member State`,
    };
  }
  return { valid: true, eori, countryCode };
}

function validatePurl(rawPurl) {
  const purl = String(rawPurl || '').trim();
  // Package URL spec: pkg:type/[namespace/]name[@version]
  const valid = /^pkg:[a-z][a-z0-9.+-]*\/[^\s]+$/.test(purl);
  return { valid, purl };
}

function validateCpe23(rawCpe) {
  const cpe = String(rawCpe || '').trim();
  const parts = cpe.split(':');
  const valid = parts.length === 13 && parts[0] === 'cpe' && parts[1] === '2.3' && ['a', 'h', 'o'].includes(parts[2]);
  return { valid, cpe };
}

function classifyProduct(input = {}) {
  const exclusion = String(input.exclusionRegime || 'NONE').trim().toUpperCase();
  const category = String(input.category || 'GENERAL_PDE').trim().toUpperCase();
  const usesHarmonisedStandard = Boolean(input.usesHarmonisedStandard);
  const memberState = String(input.memberState || 'DE').trim().toUpperCase();
  const operatorRole = String(input.operatorRole || 'MANUFACTURER').trim().toUpperCase();

  if (exclusion !== 'NONE' && ART2_EXCLUSION_REGIMES[exclusion]) {
    return {
      inScope: false,
      exclusionRegime: exclusion,
      exclusionReason: ART2_EXCLUSION_REGIMES[exclusion],
      riskClass: 'EXCLUDED',
      annexRef: 'Art. 2 Exclusion',
      conformityPath: 'NOT_APPLICABLE_EXCLUDED',
      thirdPartyMandatory: false,
      euccRequired: false,
      memberState,
      authority: EU_MEMBER_STATE_AUTHORITIES[memberState] || {
        name: memberState,
        csirt: `National CSIRT (${memberState})`,
        msa: `National Market Surveillance Authority (${memberState})`,
      },
      operatorRole,
    };
  }

  let riskClass = 'DEFAULT';
  let annexRef = 'Art. 6 Standard Product with Digital Elements (PDE)';
  let conformityPath = 'MODULE_A_SELF_ASSESSMENT';
  let thirdPartyMandatory = false;
  let euccRequired = false;
  let categoryDescription = 'Standard product with digital elements (IoT, embedded software, commercial app)';

  if (ANNEX_IV_CRITICAL_CATEGORIES[category]) {
    riskClass = 'CRITICAL';
    annexRef = 'Annex IV — Critical Product with Digital Elements (Art. 8)';
    conformityPath = 'EUCC_OR_NOTIFIED_BODY_MODULE_BC_H';
    thirdPartyMandatory = true;
    euccRequired = true;
    categoryDescription = ANNEX_IV_CRITICAL_CATEGORIES[category];
  } else if (ANNEX_III_CLASS_II_CATEGORIES[category]) {
    riskClass = 'IMPORTANT_CLASS_II';
    annexRef = 'Annex III, Part II — Important Product Class II (Art. 7(2))';
    conformityPath = 'NOTIFIED_BODY_MODULE_BC_OR_H';
    thirdPartyMandatory = true;
    categoryDescription = ANNEX_III_CLASS_II_CATEGORIES[category];
  } else if (ANNEX_III_CLASS_I_CATEGORIES[category]) {
    riskClass = 'IMPORTANT_CLASS_I';
    annexRef = 'Annex III, Part I — Important Product Class I (Art. 7(1))';
    conformityPath = usesHarmonisedStandard
      ? 'MODULE_A_VIA_HARMONISED_STANDARD'
      : 'NOTIFIED_BODY_MODULE_BC_OR_H';
    thirdPartyMandatory = !usesHarmonisedStandard;
    categoryDescription = ANNEX_III_CLASS_I_CATEGORIES[category];
  }

  return {
    inScope: true,
    exclusionRegime: 'NONE',
    riskClass,
    category,
    categoryDescription,
    annexRef,
    usesHarmonisedStandard,
    conformityPath,
    thirdPartyMandatory,
    euccRequired,
    memberState,
    authority: EU_MEMBER_STATE_AUTHORITIES[memberState] || {
      name: memberState,
      csirt: `National CSIRT (${memberState})`,
      msa: `National Market Surveillance Authority (${memberState})`,
    },
    operatorRole,
    // Key CRA statutory enforcement dates (EU 2024/2847 Art. 71)
    statutoryMilestones: {
      entryIntoForce: '2024-12-10',
      notifiedBodyApplication: '2026-06-11',
      art14EnisaReportingLive: '2026-09-11',
      fullCeMarkingCompliance: '2027-12-11',
    },
  };
}

function evaluateSupportPeriod(input = {}, nowMs = Date.now()) {
  const months = Number(input.supportPeriodMonths || 0);
  const expectedLifetimeMonths = input.expectedLifetimeMonths ? Number(input.expectedLifetimeMonths) : 60;
  const shorterLifetimeJustified = Boolean(input.shorterLifetimeJustified);
  const placedAtStr = input.placedOnMarketAt || new Date(nowMs).toISOString();
  const placedMs = Date.parse(placedAtStr);
  if (!Number.isFinite(placedMs)) {
    const err = new Error('Invalid placedOnMarketAt ISO timestamp');
    err.status = 400;
    err.code = 'INVALID_DATE';
    throw err;
  }

  const endDate = new Date(placedMs);
  endDate.setUTCMonth(endDate.getUTCMonth() + months);
  const remainingDays = Math.floor((endDate.getTime() - nowMs) / (24 * 3600 * 1000));

  const statutoryMinMonths = shorterLifetimeJustified && expectedLifetimeMonths < 60
    ? Math.max(12, expectedLifetimeMonths)
    : 60;
  const meetsArt13_8Floor = months >= statutoryMinMonths;
  let status = 'ACTIVE';
  if (!meetsArt13_8Floor) {
    status = 'NON_COMPLIANT_BELOW_5YR_FLOOR';
  } else if (remainingDays < 0) {
    status = 'EXPIRED_EOL';
  } else if (remainingDays <= 180) {
    status = 'EXPIRING_SOON';
  }

  return {
    placedOnMarketAt: new Date(placedMs).toISOString(),
    supportPeriodMonths: months,
    statutoryMinMonths,
    shorterLifetimeJustified,
    meetsArt13_8Floor,
    supportEndDate: endDate.toISOString(),
    remainingDays,
    status,
  };
}

// Art. 64 Administrative Fine Caps in exact BigInt EUR cents
function computeFineExposure(globalTurnoverEurCents) {
  const turnover = parseBigIntNonNeg(globalTurnoverEurCents, 0n);
  const tier1Fixed = 1_500_000_000n; // EUR 15,000,000.00
  const tier1Pct = (turnover * 250n) / 10_000n; // 2.5%
  const tier1Max = tier1Pct > tier1Fixed ? tier1Pct : tier1Fixed;

  const tier2Fixed = 1_000_000_000n; // EUR 10,000,000.00
  const tier2Pct = (turnover * 200n) / 10_000n; // 2.0%
  const tier2Max = tier2Pct > tier2Fixed ? tier2Pct : tier2Fixed;

  const tier3Fixed = 500_000_000n; // EUR 5,000,000.00
  const tier3Pct = (turnover * 100n) / 10_000n; // 1.0%
  const tier3Max = tier3Pct > tier3Fixed ? tier3Pct : tier3Fixed;

  return {
    globalTurnoverEurCents: turnover.toString(),
    tier1AnnexIAndArt14CapCents: tier1Max.toString(), // Art. 64(2)
    tier2OtherObligationsCapCents: tier2Max.toString(), // Art. 64(3)
    tier3FalseInfoCapCents: tier3Max.toString(), // Art. 64(4)
  };
}

function lintSbomDocument(sbomInput = {}) {
  const format = String(sbomInput.format || 'CYCLONEDX_1_5').trim().toUpperCase();
  const validFormats = new Set(['CYCLONEDX_1_5', 'CYCLONEDX_1_6', 'SPDX_2_3', 'SPDX_3_0']);
  const components = Array.isArray(sbomInput.components) ? sbomInput.components : [];
  const findings = [];

  if (!validFormats.has(format)) {
    findings.push({
      code: 'UNSUPPORTED_SBOM_FORMAT',
      severity: 'HIGH',
      message: `SBOM format "${format}" must be CycloneDX 1.5/1.6 or SPDX 2.3/3.0`,
    });
  }
  if (components.length === 0) {
    findings.push({
      code: 'EMPTY_SBOM_COMPONENTS',
      severity: 'CRITICAL',
      message: 'Annex I Part II(1) requires at least top-level dependencies documented in machine-readable SBOM',
    });
  }

  let unpatchedKevCount = 0;
  let criticalVulnCount = 0;
  const sanitizedComponents = components.map((c, idx) => {
    const name = String(c.name || '').trim();
    const version = String(c.version || '').trim();
    const purl = String(c.purl || '').trim();
    const sha256 = String(c.sha256 || '').trim();
    const license = String(c.license || 'UNKNOWN').trim();
    const vulns = Array.isArray(c.vulnerabilities) ? c.vulnerabilities : [];

    if (!name || !version) {
      findings.push({
        code: 'COMPONENT_MISSING_IDENTITY',
        severity: 'HIGH',
        message: `Component #${idx + 1} missing name or version`,
      });
    }
    if (!validatePurl(purl).valid) {
      findings.push({
        code: 'INVALID_COMPONENT_PURL',
        severity: 'MEDIUM',
        message: `Component "${name || idx}" has invalid PURL "${purl}"`,
      });
    }
    if (!/^[0-9a-f]{64}$/i.test(sha256)) {
      findings.push({
        code: 'MISSING_COMPONENT_SHA256',
        severity: 'MEDIUM',
        message: `Component "${name || idx}" missing 64-hex SHA-256 digest`,
      });
    }

    const mappedVulns = vulns.map((v) => {
      const cvss = Number(v.cvss || 0);
      const activelyExploited = Boolean(v.activelyExploited || v.kev);
      const patched = Boolean(v.patched || v.status === 'PATCHED' || v.status === 'NOT_AFFECTED');
      if (activelyExploited && !patched) {
        unpatchedKevCount += 1;
        findings.push({
          code: 'UNPATCHED_KEV_DETECTED',
          severity: 'CRITICAL',
          cve: v.cve || 'CVE-UNKNOWN',
          component: `${name}@${version}`,
          message: `Actively exploited vulnerability ${v.cve || 'UNKNOWN'} in ${name}@${version} blocks EU market placement (Annex I Part I(2)(a))`,
        });
      }
      if (cvss >= 9.0 && !patched) {
        criticalVulnCount += 1;
      }
      return {
        cve: String(v.cve || 'CVE-UNKNOWN').trim().toUpperCase(),
        cvss,
        activelyExploited,
        patched,
        vexStatus: patched ? (v.vexStatus || 'FIXED') : 'AFFECTED',
      };
    });

    return {
      name,
      version,
      purl,
      sha256,
      license,
      topLevel: c.topLevel !== false,
      vulnerabilities: mappedVulns,
    };
  });

  const hasHardBlocker = findings.some(
    (f) => f.code === 'UNSUPPORTED_SBOM_FORMAT' || f.code === 'EMPTY_SBOM_COMPONENTS' || f.code === 'UNPATCHED_KEV_DETECTED'
  );

  return {
    format,
    componentCount: sanitizedComponents.length,
    unpatchedKevCount,
    criticalVulnCount,
    compliant: !hasHardBlocker,
    findings,
    components: sanitizedComponents,
  };
}

// Art. 14 ENISA Single Reporting Platform (SRP) — 24h / 72h / 14d (AEV) or 30d (Severe Incident)
function evaluateEnisaSla(report, nowMs = Date.now()) {
  const reportType = String(report.reportType || 'ACTIVELY_EXPLOITED_VULNERABILITY').toUpperCase();
  const awareMs = Date.parse(report.awareAt);
  if (!Number.isFinite(awareMs)) {
    const err = new Error('Invalid awareAt ISO timestamp');
    err.status = 400;
    err.code = 'INVALID_DATE';
    throw err;
  }

  const earlyWarningDueMs = awareMs + 24 * 3600 * 1000;
  const notificationDueMs = awareMs + 72 * 3600 * 1000;

  let finalReportDueMs = null;
  let finalBasis = null;
  if (reportType === 'ACTIVELY_EXPLOITED_VULNERABILITY') {
    if (report.mitigationAvailableAt) {
      finalReportDueMs = Date.parse(report.mitigationAvailableAt) + 14 * 24 * 3600 * 1000;
      finalBasis = 'Art. 14(2)(c): 14 days from corrective/mitigating measure availability';
    } else {
      finalBasis = 'Art. 14(2)(c): 14-day clock starts once corrective/mitigating measure is available';
    }
  } else {
    const baseMs = report.notificationSubmittedAt ? Date.parse(report.notificationSubmittedAt) : notificationDueMs;
    finalReportDueMs = baseMs + 30 * 24 * 3600 * 1000;
    finalBasis = 'Art. 14(4)(c): 1 month (30 days) after 72h severe incident notification';
  }

  const earlySubmittedMs = report.earlyWarningSubmittedAt ? Date.parse(report.earlyWarningSubmittedAt) : null;
  const notifSubmittedMs = report.notificationSubmittedAt ? Date.parse(report.notificationSubmittedAt) : null;
  const finalSubmittedMs = report.finalReportSubmittedAt ? Date.parse(report.finalReportSubmittedAt) : null;

  const earlyWarningOverdue = earlySubmittedMs
    ? earlySubmittedMs > earlyWarningDueMs
    : nowMs > earlyWarningDueMs;
  const notificationOverdue = notifSubmittedMs
    ? notifSubmittedMs > notificationDueMs
    : nowMs > notificationDueMs;
  const finalReportOverdue = finalReportDueMs !== null
    ? (finalSubmittedMs ? finalSubmittedMs > finalReportDueMs : nowMs > finalReportDueMs)
    : false;

  const breachCodes = [];
  if (earlyWarningOverdue) breachCodes.push('EARLY_WARNING_24H_OVERDUE');
  if (notificationOverdue) breachCodes.push('NOTIFICATION_72H_OVERDUE');
  if (finalReportOverdue) breachCodes.push('FINAL_REPORT_OVERDUE');

  return {
    reportType,
    awareAt: new Date(awareMs).toISOString(),
    earlyWarningDueAt: new Date(earlyWarningDueMs).toISOString(),
    earlyWarningRemainingMinutes: earlySubmittedMs ? 0 : Math.floor((earlyWarningDueMs - nowMs) / 60000),
    earlyWarningSubmittedAt: report.earlyWarningSubmittedAt || null,
    earlyWarningOverdue,
    notificationDueAt: new Date(notificationDueMs).toISOString(),
    notificationRemainingMinutes: notifSubmittedMs ? 0 : Math.floor((notificationDueMs - nowMs) / 60000),
    notificationSubmittedAt: report.notificationSubmittedAt || null,
    notificationOverdue,
    finalReportDueAt: finalReportDueMs ? new Date(finalReportDueMs).toISOString() : null,
    finalReportBasis: finalBasis,
    finalReportSubmittedAt: report.finalReportSubmittedAt || null,
    finalReportOverdue,
    userAdvisorySentAt: report.userAdvisorySentAt || null,
    slaBreached: breachCodes.length > 0,
    breachCodes,
  };
}

module.exports = {
  EU_MEMBER_STATE_AUTHORITIES,
  EU27_CODES,
  ANNEX_III_CLASS_I_CATEGORIES,
  ANNEX_III_CLASS_II_CATEGORIES,
  ANNEX_IV_CRITICAL_CATEGORIES,
  ART2_EXCLUSION_REGIMES,
  ANNEX_I_REQUIREMENTS,
  ANNEX_I_CODES,
  NON_WAIVABLE_CODES,
  parseBigIntNonNeg,
  validateEori,
  validatePurl,
  validateCpe23,
  classifyProduct,
  evaluateSupportPeriod,
  computeFineExposure,
  lintSbomDocument,
  evaluateEnisaSla,
};
