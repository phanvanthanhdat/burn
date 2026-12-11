'use strict';

const VALID_JURISDICTIONS = new Set([
  'US_CHIPS_NIST',
  'EU_CHIPS_NIS2',
  'TW_MOEA_SEMI',
  'JP_METI_SEMI',
  'KR_MOTIE_SEMI',
]);

const VALID_FAB_TYPES = new Set([
  'LEADING_EDGE_300MM_LOGIC',
  'MEMORY_DRAM_NAND_FAB',
  'POWER_SIC_GAN_200MM',
  'OSAT_ADVANCED_PACKAGING',
  'PHOTOMASK_EUV_FACILITY',
]);

const VALID_TOOL_TYPES = new Set([
  'EUV_DUV_LITHOGRAPHY',
  'PLASMA_ETCH_CVD',
  'METROLOGY_INSPECTION',
  'AMHS_OHT_ROBOTICS',
  'SECS_GEM_CELL_CONTROLLER',
]);

const APPROVED_HSMS_SUITES = new Set([
  'TLS1.3-MTLS-AES256-GCM',
  'TLS1.2-MTLS-FIPS140-3',
  'IPSEC-IKEV2-AES256-GCM',
  'AIRGAP-SERIAL-SECS1',
]);

const EOL_OS_PATTERNS = [
  /windows\s*(xp|2000|2003|2008|7|8(\.0)?)\b/i,
  /centos\s*[567]\b/i,
  /rhel\s*[567]\b/i,
  /ubuntu\s*(14|16|18)\.04\b/i,
];

const NON_WAIVABLE_CONTROL_CODES = new Set(['SEM-INC-1', 'SEM-INC-2']);

const MANDATORY_CONTROLS_CATALOG = [
  {
    code: 'SEM-OS-1',
    pillar: 'OS_LIFECYCLE',
    title: 'SEMI E187 §4.1 Supported Tool Controller OS Lifecycle & EOL Mitigation',
    reference: 'SEMI E187 §4.1 / IEC 62443-3-3 SR 7.6',
    nonWaivable: false,
  },
  {
    code: 'SEM-OS-2',
    pillar: 'OS_LIFECYCLE',
    title: 'SEMI E187 §4.2 Hardened OS Baseline, Disabled Unused Services & Secure Boot',
    reference: 'SEMI E187 §4.2 / NIST SP 800-82 Rev. 3',
    nonWaivable: false,
  },
  {
    code: 'SEM-NET-1',
    pillar: 'NETWORK_HSMS',
    title: 'SEMI E187 §5.1 SECS/GEM HSMS Strict Port Allowlist & Zero Direct External Routing',
    reference: 'SEMI E187 §5.1 / SEMI E37 HSMS',
    nonWaivable: false,
  },
  {
    code: 'SEM-NET-2',
    pillar: 'NETWORK_HSMS',
    title: 'IEC 62443-3-3 Cleanroom Bay Micro-Segmentation & Authenticated mTLS/IPsec Conduits',
    reference: 'IEC 62443-3-3 SR 5.1 / US CHIPS Act Supply Chain',
    nonWaivable: false,
  },
  {
    code: 'SEM-END-1',
    pillar: 'ENDPOINT_MFEI',
    title: 'SEMI E188 MFEI Dual-Engine Offline Malware Scan (<=24h) Prior to Cleanroom Move-In',
    reference: 'SEMI E188 §5 / Foundry Move-In Gate',
    nonWaivable: false,
  },
  {
    code: 'SEM-END-2',
    pillar: 'ENDPOINT_MFEI',
    title: 'SEMI E187 §6.1 Application Allowlisting, Physical USB Locks & Media Sanitization Kiosk',
    reference: 'SEMI E187 §6.1 / SEMI E188 §6',
    nonWaivable: false,
  },
  {
    code: 'SEM-PAT-1',
    pillar: 'RECIPE_PATCH',
    title: 'Dual-Control Recipe/Firmware Update Gate with Chamber Dry-Run & Golden Rollback Image',
    reference: 'SEMI E187 §4.3 / IEC 62443-2-3',
    nonWaivable: false,
  },
  {
    code: 'SEM-PAT-2',
    pillar: 'RECIPE_PATCH',
    title: 'Fab Equipment Controller SBOM & Sub-Tier Semiconductor OEM Attestation',
    reference: 'SEMI E187 §8 / EU Chips Act / US EO 14028',
    nonWaivable: false,
  },
  {
    code: 'SEM-MON-1',
    pillar: 'MONITORING_AUDIT',
    title: 'SEMI E187 §7.1 Centralized Cleanroom SIEM/Syslog Forwarding & Tamper-Evident Logs',
    reference: 'SEMI E187 §7.1 / IEC 62443-3-3 SR 2.8',
    nonWaivable: false,
  },
  {
    code: 'SEM-MON-2',
    pillar: 'MONITORING_AUDIT',
    title: 'Vendor Remote Diagnostics Zero-Standing-Privilege Jump-Host & Session Recording',
    reference: 'SEMI E187 §5.3 / NIST SP 800-82',
    nonWaivable: false,
  },
  {
    code: 'SEM-INC-1',
    pillar: 'INCIDENT_REPORTING',
    title: 'Mandatory 1h Tool Quarantine, 24h Fab-CSIRT / NIS2 & 72h Foundry Customer Breach Notice',
    reference: 'EU NIS2 Art. 23 / US CIRCIA / Foundry MSA',
    nonWaivable: true,
  },
  {
    code: 'SEM-INC-2',
    pillar: 'INCIDENT_REPORTING',
    title: 'Tamper-Evident Cleanroom Telemetry & Malware Quarantine Forensics (>=36 Months)',
    reference: 'SEMI E187 §7.2 / EU NIS2 / CHIPS Compliance',
    nonWaivable: true,
  },
];

const INCIDENT_SEVERITY_HOURS = {
  CLEANROOM_MALWARE_OUTBREAK: 1,
  SECS_GEM_RECIPE_TAMPER: 4,
  OEM_REMOTE_INTRUSION: 24,
  MFEI_SCAN_ANOMALY_SUSPECT: 72,
};

const VALID_PATCH_TYPES = new Set([
  'OS_SECURITY_ROLLUP',
  'TOOL_FIRMWARE_UPDATE',
  'RECIPE_CONTROLLER_BUILD',
  'HSMS_CERT_ROTATION',
]);

function validateFabEquipmentId(raw) {
  const input = String(raw || '').trim().toUpperCase();
  const match = input.match(/^(FAB|OSAT|LAB)(\d{2})-([A-Z]{3,6})-([A-Z0-9]{3,8})$/);
  if (!match) {
    return {
      valid: false,
      normalized: null,
      reason: 'Fab Equipment ID (EQPID) must match (FAB|OSAT|LAB)NN-AREA-UNIT (e.g. FAB12-LITH-EUV01 or OSAT01-TEST-042A)',
    };
  }
  const fabNum = Number(match[2]);
  const unitCode = match[4];
  if (fabNum < 1 || fabNum > 99) {
    return {
      valid: false,
      normalized: null,
      reason: 'Fab site number in EQPID must be 01..99',
    };
  }
  if (/^0+$/.test(unitCode)) {
    return {
      valid: false,
      normalized: null,
      reason: 'Equipment unit identifier cannot be all zeros',
    };
  }
  return {
    valid: true,
    normalized: input,
    facilityPrefix: `${match[1]}${match[2]}`,
    processArea: match[3],
    unitCode,
  };
}

function validateSemiLotId(raw) {
  const input = String(raw || '').trim().toUpperCase();
  const structured = input.match(/^(LOT|FOUP)-(\d{4})-([A-Z0-9]{2,5})-(\d{4,6})$/);
  if (structured) {
    const year = Number(structured[2]);
    const seq = Number(structured[4]);
    if (year < 2000 || year > 2099 || seq <= 0) {
      return {
        valid: false,
        normalized: null,
        reason: 'SEMI Lot/FOUP year must be 2000..2099 and sequence must be non-zero',
      };
    }
    return {
      valid: true,
      normalized: input,
      format: structured[1] === 'FOUP' ? 'SEMI_E47_FOUP_CARRIER' : 'SEMI_M12_WAFER_LOT',
      year,
      sequence: seq,
    };
  }
  const semiM12 = input.match(/^[A-HJ-NP-Z0-9]{8,12}$/);
  if (semiM12 && !/^0+$/.test(input) && /[A-HJ-NP-Z]/.test(input) && /\d/.test(input)) {
    return {
      valid: true,
      normalized: input,
      format: 'SEMI_M12_LASER_SCRIBE',
      year: null,
      sequence: null,
    };
  }
  return {
    valid: false,
    normalized: null,
    reason: 'SEMI Lot/FOUP ID must match LOT-YYYY-AREA-NNNN, FOUP-YYYY-300MM-NNNNN, or 8-12 char SEMI M12 alphanumeric (no I/O)',
  };
}

function validateSiteRegistrationId(raw) {
  const input = String(raw || '').trim().toUpperCase();
  const patterns = [
    { type: 'US_CHIPS_FAB', regex: /^CHIPS-US-\d{4}-\d{4}$/ },
    { type: 'EU_CHIPS_FAB', regex: /^EUCHIPS-[A-Z]{2}-\d{4}-\d{4}$/ },
    { type: 'TW_SEMI_FAB', regex: /^TWFAB-\d{2}-\d{4}$/ },
    { type: 'JP_METI_FAB', regex: /^JPFAB-[A-Z]{2}-\d{4}$/ },
    { type: 'KR_MOTIE_FAB', regex: /^KRFAB-[A-Z]{2}-\d{4}$/ },
  ];
  for (const p of patterns) {
    if (p.regex.test(input)) {
      const tail = input.split('-').pop();
      if (/^0+$/.test(tail)) {
        return {
          valid: false,
          normalized: null,
          reason: 'Semiconductor site registration sequence cannot be all zeros',
        };
      }
      return {
        valid: true,
        normalized: input,
        registrationType: p.type,
      };
    }
  }
  return {
    valid: false,
    normalized: null,
    reason: 'Site Registration ID must be CHIPS-US-YYYY-NNNN, EUCHIPS-CC-YYYY-NNNN, TWFAB-NN-NNNN, JPFAB-CC-NNNN, or KRFAB-CC-NNNN',
  };
}

function isEolOperatingSystem(osName) {
  const text = String(osName || '').trim();
  if (!text) return true;
  return EOL_OS_PATTERNS.some((rx) => rx.test(text));
}

function classifyFabTier(fab) {
  const type = String(fab.fabType || 'LEADING_EDGE_300MM_LOGIC').toUpperCase();
  const wspm = Math.max(1000, Number(fab.wspmCapacity || 25000));
  const nodeNm = Number(fab.processNodeNm || 28);
  const criticalDefense = Boolean(fab.chipsActFunded);
  if (
    type === 'LEADING_EDGE_300MM_LOGIC' ||
    type === 'PHOTOMASK_EUV_FACILITY' ||
    nodeNm <= 7 ||
    wspm >= 50000 ||
    criticalDefense
  ) {
    return {
      riskTier: 'TIER_1_STRATEGIC_FOUNDRY',
      requiredSecurityLevel: 'IEC_62443_SL3_SEMI_E187_E188',
      mfeiScanMaxAgeHours: 24,
      mandatoryDualScan: true,
    };
  }
  if (type === 'MEMORY_DRAM_NAND_FAB' || type === 'POWER_SIC_GAN_200MM' || wspm >= 15000) {
    return {
      riskTier: 'TIER_2_VOLUME_SEMICONDUCTOR_FAB',
      requiredSecurityLevel: 'IEC_62443_SL2_SEMI_E187_E188',
      mfeiScanMaxAgeHours: 24,
      mandatoryDualScan: true,
    };
  }
  return {
    riskTier: 'TIER_3_OSAT_SPECIALTY_FACILITY',
    requiredSecurityLevel: 'SEMI_E187_BASELINE',
    mfeiScanMaxAgeHours: 48,
    mandatoryDualScan: true,
  };
}

function evaluateToolCompliance(tool) {
  const issues = [];
  const eqpCheck = validateFabEquipmentId(tool.equipmentId);
  if (!eqpCheck.valid) {
    issues.push(`INVALID_EQPID:${eqpCheck.reason}`);
  }
  const type = String(tool.toolType || '').toUpperCase();
  if (!VALID_TOOL_TYPES.has(type)) {
    issues.push(`UNSUPPORTED_TOOL_TYPE:${type || 'EMPTY'}`);
  }
  const suite = String(tool.hsmsCryptoSuite || '').toUpperCase();
  if (!APPROVED_HSMS_SUITES.has(suite)) {
    issues.push(`UNAPPROVED_HSMS_CRYPTO_SUITE:${suite || 'CLEARTEXT_HSMS'}`);
  }
  if (!tool.hsmsPortAllowlistEnforced) {
    issues.push('HSMS_PORT_ALLOWLIST_MISSING');
  }
  if (!tool.fabExternalRoutingBlocked) {
    issues.push('FAB_EXTERNAL_DIRECT_ROUTING_EXPOSED');
  }
  if (!tool.usbPhysicalLockEnabled) {
    issues.push('CLEANROOM_USB_PHYSICAL_LOCK_MISSING');
  }
  if (!tool.appAllowlistingEnabled) {
    issues.push('ENDPOINT_APP_ALLOWLISTING_DISABLED');
  }
  const eol = isEolOperatingSystem(tool.controllerOs);
  if (eol && !tool.eolCompensatingFirewall) {
    issues.push(`UNMITIGATED_EOL_OS:${tool.controllerOs || 'UNKNOWN'}`);
  }
  const goldenHash = String(tool.goldenImageSha256 || '').trim();
  if (!/^[a-f0-9]{64}$/i.test(goldenHash)) {
    issues.push('GOLDEN_IMAGE_SHA256_MISSING');
  }
  if (!tool.siemSyslogEnabled) {
    issues.push('CLEANROOM_SIEM_LOGGING_DISABLED');
  }
  return {
    compliant: issues.length === 0,
    isEolOs: eol,
    issues,
  };
}

function evaluateMfeiAuditCompliance(audit) {
  const issues = [];
  const scanEngines = Number(audit.malwareScanEnginesCount ?? 0);
  const sigAgeHours = Number(audit.signatureAgeHours ?? 999);
  const malwareFindings = Number(audit.malwareFindingsCount ?? 0);
  const unauthHsmsPaths = Number(audit.unauthenticatedHsmsPaths ?? 0);
  const directInternetPaths = Number(audit.fabDirectInternetPaths ?? 0);
  const logRetentionMonths = Number(audit.forensicLogRetentionMonths ?? 0);

  if (scanEngines < 2) {
    issues.push(`SEMI_E188_INSUFFICIENT_MALWARE_ENGINES:${scanEngines}_LT_2`);
  }
  if (sigAgeHours > 24) {
    issues.push(`SEMI_E188_STALE_MALWARE_SIGNATURES:${sigAgeHours}H_GT_24H`);
  }
  if (malwareFindings > 0) {
    issues.push(`SEMI_E188_MALWARE_DETECTED:${malwareFindings}`);
  }
  if (!audit.usbMediaSanitizedAtKiosk) {
    issues.push('SEMI_E188_MEDIA_KIOSK_SANITIZATION_MISSING');
  }
  if (unauthHsmsPaths > 0) {
    issues.push(`SECS_GEM_UNAUTH_HSMS_PATHS:${unauthHsmsPaths}`);
  }
  if (directInternetPaths > 0) {
    issues.push(`CLEANROOM_DIRECT_INTERNET_PATHS:${directInternetPaths}`);
  }
  if (logRetentionMonths < 36) {
    issues.push(`FORENSIC_LOG_RETENTION_BELOW_36M:${logRetentionMonths}`);
  }
  return {
    compliant: issues.length === 0,
    issues,
  };
}

function evaluatePatchPackageCompliance(pkg) {
  const issues = [];
  const pType = String(pkg.patchType || '').toUpperCase();
  if (!VALID_PATCH_TYPES.has(pType)) {
    issues.push(`INVALID_PATCH_TYPE:${pType || 'EMPTY'}`);
  }
  if (!pkg.signedPackageVerified) {
    issues.push('OEM_SIGNED_PACKAGE_NOT_VERIFIED');
  }
  if (!pkg.chamberDryRunPassed) {
    issues.push('CHAMBER_DRY_RUN_VERIFICATION_MISSING');
  }
  if (!pkg.rollbackImageReady) {
    issues.push('GOLDEN_ROLLBACK_IMAGE_NOT_READY');
  }
  const scanEngines = Number(pkg.kioskScanEnginesCount ?? 0);
  if (scanEngines < 2) {
    issues.push(`KIOSK_DUAL_SCAN_INSUFFICIENT:${scanEngines}`);
  }
  if (pkg.isMitigatedLegacyPatch && String(pkg.compensatingControls || '').trim().length < 15) {
    issues.push('LEGACY_PATCH_COMPENSATING_CONTROLS_REQUIRED');
  }
  return {
    compliant: issues.length === 0,
    issues,
  };
}

function computeIncidentDeadline(incident) {
  const severity = String(incident.severity || 'OEM_REMOTE_INTRUSION').toUpperCase();
  const hours = INCIDENT_SEVERITY_HOURS[severity] || 24;
  const detectedMs = new Date(incident.detectedAt || Date.now()).getTime();
  const deadlineMs = detectedMs + hours * 3600 * 1000;
  const nowMs = Date.now();
  const remainingHours = Math.round(((deadlineMs - nowMs) / 3600000) * 100) / 100;
  const notified = Boolean(incident.regulatorNotifiedAt);
  const overdue = !notified && incident.status !== 'CLOSED' && nowMs > deadlineMs;
  return {
    statutoryWindowHours: hours,
    deadlineAt: new Date(deadlineMs).toISOString(),
    remainingHours,
    overdue,
  };
}

function computeFabFinancialExposure(fab, gateResult) {
  const wspm = BigInt(Math.max(1000, Math.round(Number(fab.wspmCapacity || 25000))));
  const waferValueUsd = BigInt(Math.max(500, Math.round(Number(fab.avgWaferValueUsd || 8500))));
  const downtimeHours = BigInt(Math.max(0, Math.round(Number(fab.estimatedOutageHours || 24))));
  const blockers = gateResult && Array.isArray(gateResult.blockers) ? gateResult.blockers : [];

  // Exact BigInt hourly wafer revenue exposure: (WSPM * waferValueUsd * downtimeHours) / 720h
  const waferDowntimeExposureUsd = blockers.length > 0 ? (wspm * waferValueUsd * downtimeHours) / 720n : 0n;

  // Foundry MSA SEMI E187/E188 non-compliance liquidated damages ($50,000 per tool/MFEI blocker + $25,000 per control/vendor blocker)
  let msaPenaltyUsd = 0n;
  let regulatoryFineUsd = 0n;
  for (const b of blockers) {
    if (b.startsWith('TOOL_') || b.startsWith('MFEI_') || b.startsWith('PATCH_')) {
      msaPenaltyUsd += 50000n;
    } else if (b.startsWith('OVERDUE_INCIDENT') || b.startsWith('OPEN_CRITICAL_INCIDENT')) {
      regulatoryFineUsd += 250000n;
    } else {
      msaPenaltyUsd += 25000n;
    }
  }

  // EU NIS2 / CHIPS Act strategic facility surcharge if Tier 1 and blocked
  if (blockers.length > 0 && String(fab.jurisdiction || '').toUpperCase() === 'EU_CHIPS_NIS2') {
    regulatoryFineUsd += 150000n;
  }

  const totalExposureUsd = waferDowntimeExposureUsd + msaPenaltyUsd + regulatoryFineUsd;
  return {
    waferDowntimeExposureUsd: waferDowntimeExposureUsd.toString(),
    foundryMsaPenaltyUsd: msaPenaltyUsd.toString(),
    regulatoryFineUsd: regulatoryFineUsd.toString(),
    totalExposureUsd: totalExposureUsd.toString(),
  };
}

module.exports = {
  VALID_JURISDICTIONS,
  VALID_FAB_TYPES,
  VALID_TOOL_TYPES,
  APPROVED_HSMS_SUITES,
  NON_WAIVABLE_CONTROL_CODES,
  MANDATORY_CONTROLS_CATALOG,
  INCIDENT_SEVERITY_HOURS,
  VALID_PATCH_TYPES,
  validateFabEquipmentId,
  validateSemiLotId,
  validateSiteRegistrationId,
  isEolOperatingSystem,
  classifyFabTier,
  evaluateToolCompliance,
  evaluateMfeiAuditCompliance,
  evaluatePatchPackageCompliance,
  computeIncidentDeadline,
  computeFabFinancialExposure,
};
