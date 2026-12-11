'use strict';

const VALID_JURISDICTIONS = new Set([
  'US_FCC_USSPACECOM',
  'EU_SPACE_ACT_ESA',
  'UK_UKSA_OFCOM',
  'JP_JAXA_MIC',
  'INTL_ITU_UN',
]);

const VALID_ORBITAL_REGIMES = new Set([
  'LEO_CONSTELLATION',
  'MEO_PNT_COMMS',
  'GEO_FSS_BSS',
  'CISLUNAR_DEEP_SPACE',
  'GSAAS_GROUND_NETWORK',
]);

const VALID_SEGMENT_TYPES = new Set([
  'SPACECRAFT_TT_C',
  'SPACECRAFT_PAYLOAD',
  'MOC_COMMAND_SERVER',
  'GSAAS_RF_ANTENNA',
  'KEY_MANAGEMENT_HSM',
]);

const APPROVED_SDLS_SUITES = new Set([
  'AES-256-GCM',
  'AES-256-CCM',
  'CHACHA20-POLY1305',
  'HMAC-SHA256-SDLS',
]);

const NON_WAIVABLE_CONTROL_CODES = new Set(['SPC-INC-1', 'SPC-INC-2']);

const MANDATORY_CONTROLS_CATALOG = [
  {
    code: 'SPC-SDL-1',
    pillar: 'SDLS_CRYPTO',
    title: 'CCSDS 355.0-B-2 SDLS Authenticated Telecommand (TC) & Anti-Replay Sequence Enforcement',
    reference: 'CCSDS 355.0-B-2 / SPD-5 Principle 4 / NIST IR 8401',
    nonWaivable: false,
  },
  {
    code: 'SPC-SDL-2',
    pillar: 'SDLS_CRYPTO',
    title: 'Mission Telemetry Confidentiality & FIPS 140-3 / CNSA 2.0 Orbital Key Rotation (<=90d)',
    reference: 'CCSDS 355.0-B-2 / NIST IR 8270 / EU Space Act Art. 14',
    nonWaivable: false,
  },
  {
    code: 'SPC-MOC-1',
    pillar: 'MOC_AIRGAP',
    title: 'Mission Operations Center (MOC) Ground-Segment Air-Gap & Zero Direct Internet Paths',
    reference: 'NIST IR 8401 SC-7 / SPD-5 Principle 2',
    nonWaivable: false,
  },
  {
    code: 'SPC-MOC-2',
    pillar: 'MOC_AIRGAP',
    title: 'RF Uplink Dual-Control Interlock & Zero-Trust GSaaS Antenna Bastion Segmentation',
    reference: 'NIST IR 8401 AC-5 / ISO 27001 / EU NIS2 Art. 21',
    nonWaivable: false,
  },
  {
    code: 'SPC-RF-1',
    pillar: 'RF_ANTI_JAM',
    title: 'RF Spectrum Anti-Jamming & GNSS/TT&C Spoofing Anomaly Detection Telemetry',
    reference: 'ITU Radio Regs Art. 15 / SPD-5 / NIST IR 8270',
    nonWaivable: false,
  },
  {
    code: 'SPC-RF-2',
    pillar: 'RF_ANTI_JAM',
    title: 'Autonomous Spacecraft Safe-Mode Fallback & Watchdog Recovery Verification',
    reference: 'SPD-5 Principle 3 / ECSS-E-ST-70-11C',
    nonWaivable: false,
  },
  {
    code: 'SPC-FSW-1',
    pillar: 'FLIGHT_SW',
    title: 'Cryptographically Signed Flight Software (FSW) & Dual-Partition On-Orbit Rollback',
    reference: 'NIST IR 8270 / CCSDS 355.0-B-2 / NASA-STD-1006',
    nonWaivable: false,
  },
  {
    code: 'SPC-FSW-2',
    pillar: 'FLIGHT_SW',
    title: 'Radiation-Hardened Bus/Payload SBOM & Clean-Room Build Kiosk Integrity',
    reference: 'SPD-5 Principle 1 / EU Space Act Supply Chain',
    nonWaivable: false,
  },
  {
    code: 'SPC-DEO-1',
    pillar: 'DEORBIT_RESILIENCE',
    title: 'FCC 5-Year LEO Deorbit / GEO Graveyard Passivation Command Authentication',
    reference: 'US FCC 47 CFR §25.114 & 22-74 / EU Space Act Debris',
    nonWaivable: false,
  },
  {
    code: 'SPC-DEO-2',
    pillar: 'DEORBIT_RESILIENCE',
    title: 'Space Situational Awareness (SSA) Ephemeris & Conjunction Telemetry Integrity',
    reference: 'SPD-3 / EU SST / NIST IR 8270',
    nonWaivable: false,
  },
  {
    code: 'SPC-INC-1',
    pillar: 'INCIDENT_REPORTING',
    title: 'Mandatory 4h/24h Space-ISAC, EU NIS2 Space CSIRT & FCC Cyber/RF Incident Notification',
    reference: 'EU NIS2 Art. 23 / US CIRCIA / FCC 47 CFR Part 25',
    nonWaivable: true,
  },
  {
    code: 'SPC-INC-2',
    pillar: 'INCIDENT_REPORTING',
    title: 'Tamper-Evident Orbital Telemetry & Command-Log Forensic Preservation (>=36 Months)',
    reference: 'EU Space Act / NIST IR 8401 AU-9 / Space-ISAC',
    nonWaivable: true,
  },
];

const INCIDENT_SEVERITY_HOURS = {
  UNAUTH_TC_HIJACK: 4,
  RF_JAMMING_SPOOFING: 24,
  GROUND_MOC_INTRUSION: 24,
  TELEMETRY_ANOMALY_SUSPECT: 72,
};

const VALID_UPLINK_TYPES = new Set([
  'FSW_FIRMWARE_UPLINK',
  'SDLS_KEY_REKEY',
  'FPGA_BITSTREAM_PATCH',
  'DEORBIT_BURN_SEQUENCE',
]);

function validateNoradCatId(raw) {
  const input = String(raw || '').trim();
  if (!/^\d{5,9}$/.test(input)) {
    return {
      valid: false,
      normalized: null,
      reason: 'NORAD SATCAT ID must be 5 to 9 numeric digits (e.g. 58412 or 000058412)',
    };
  }
  const num = Number(input);
  if (!Number.isInteger(num) || num <= 0 || num > 339999999) {
    return {
      valid: false,
      normalized: null,
      reason: 'NORAD SATCAT ID must be in range 00001..339999999 and non-zero',
    };
  }
  const era = input.length <= 5 ? 'LEGACY_5_DIGIT' : 'EXPANDED_9_DIGIT';
  return {
    valid: true,
    normalized: input.length <= 5 ? input.padStart(5, '0') : input.padStart(9, '0'),
    numericId: num,
    era,
  };
}

function validateCosparId(raw) {
  const input = String(raw || '').trim().toUpperCase();
  const match = input.match(/^(\d{4})-(\d{3})([A-HJ-NP-Z]{1,3})$/);
  if (!match) {
    return {
      valid: false,
      normalized: null,
      reason: 'COSPAR International Designator must match YYYY-NNNP[PP] (e.g. 2025-042A; letters I and O prohibited)',
    };
  }
  const year = Number(match[1]);
  const launchNum = Number(match[2]);
  const piece = match[3];
  if (year < 1957 || year > 2099) {
    return {
      valid: false,
      normalized: null,
      reason: 'COSPAR launch year must be between 1957 (Sputnik 1) and 2099',
    };
  }
  if (launchNum < 1 || launchNum > 999) {
    return {
      valid: false,
      normalized: null,
      reason: 'COSPAR launch number must be 001..999',
    };
  }
  return {
    valid: true,
    normalized: `${match[1]}-${match[2]}${piece}`,
    launchYear: year,
    launchNumber: launchNum,
    piece,
  };
}

function validateSpaceFilingId(raw) {
  const input = String(raw || '').trim().toUpperCase();
  const patterns = [
    { type: 'US_FCC_SPACE_STATION', regex: /^S\d{4}$/ },
    { type: 'US_FCC_EARTH_STATION', regex: /^E\d{6}$/ },
    { type: 'ITU_SNS_FILING', regex: /^ITU-[A-Z]{3}-\d{4}-\d{4}$/ },
    { type: 'EU_SPACE_ACT_REGISTRY', regex: /^EUSA-SAT-\d{4}-\d{4}$/ },
    { type: 'UKSA_OSA_LICENSE', regex: /^UKSA-OSA-\d{4}-\d{4}$/ },
  ];
  for (const p of patterns) {
    if (p.regex.test(input)) {
      if (/[0]{4,}$/.test(input.replace(/^[A-Z-]+/, ''))) {
        return {
          valid: false,
          normalized: null,
          reason: 'Space filing identifier sequence cannot be all zeros',
        };
      }
      return {
        valid: true,
        normalized: input,
        filingType: p.type,
      };
    }
  }
  return {
    valid: false,
    normalized: null,
    reason: 'Space Filing ID must be FCC Space (S2948), FCC Earth (E190421), ITU (ITU-USA-2025-0412), EU Space Act (EUSA-SAT-2025-0142), or UKSA (UKSA-OSA-2025-0091)',
  };
}

function classifyMissionTier(mission) {
  const regime = String(mission.orbitalRegime || 'LEO_CONSTELLATION').toUpperCase();
  const satCount = Math.max(1, Number(mission.spacecraftCount || 1));
  const dualUse = Boolean(mission.govDualUse);
  if (regime === 'GEO_FSS_BSS' || regime === 'MEO_PNT_COMMS' || regime === 'CISLUNAR_DEEP_SPACE' || satCount >= 50 || dualUse) {
    return {
      riskTier: 'TIER_1_NATIONAL_CRITICAL',
      requiredSdlsLevel: 'CCSDS_SDLS_AUTH_ENCRYPTION_FIPS140_3',
      auditCadenceMonths: 12,
      deorbitMandateYears: regime === 'GEO_FSS_BSS' ? 0 : 5,
    };
  }
  if (satCount >= 4 || regime === 'GSAAS_GROUND_NETWORK') {
    return {
      riskTier: 'TIER_2_COMMERCIAL_CONSTELLATION',
      requiredSdlsLevel: 'CCSDS_SDLS_AUTH_ENCRYPTION',
      auditCadenceMonths: 12,
      deorbitMandateYears: 5,
    };
  }
  return {
    riskTier: 'TIER_3_CUBESAT_EXPERIMENTAL',
    requiredSdlsLevel: 'CCSDS_SDLS_AUTHENTICATION',
    auditCadenceMonths: 24,
    deorbitMandateYears: 5,
  };
}

function evaluateSpaceAssetCompliance(asset) {
  const violations = [];
  const seg = String(asset.segmentType || '').toUpperCase();
  const suite = String(asset.cryptoSuite || 'NONE').toUpperCase();
  const keyRotDays = Number(asset.keyRotationDays);
  const requiresStrictTc = seg === 'SPACECRAFT_TT_C' || seg === 'MOC_COMMAND_SERVER' || seg === 'GSAAS_RF_ANTENNA';

  if (requiresStrictTc && !asset.sdlsAuthenticatedTc) {
    violations.push('CCSDS 355.0-B-2 SDLS authenticated Telecommand (TC) is disabled on RF/command path');
  }
  if (requiresStrictTc && !asset.antiReplayCounterEnabled) {
    violations.push('CCSDS SDLS anti-replay sequence number window is disabled');
  }
  if (!APPROVED_SDLS_SUITES.has(suite)) {
    violations.push(`Unapproved or weak crypto suite "${suite}" (must be AES-256-GCM, AES-256-CCM, CHACHA20-POLY1305, or HMAC-SHA256-SDLS)`);
  }
  if ((seg === 'MOC_COMMAND_SERVER' || seg === 'KEY_MANAGEMENT_HSM' || seg === 'SPACECRAFT_TT_C') && !asset.mocAirGapEnforced) {
    violations.push('NIST IR 8401 Mission Operations Center (MOC) air-gap / RF uplink isolation is not enforced');
  }
  if (requiresStrictTc && !asset.rfUplinkDualControl) {
    violations.push('RF uplink dual-control command interlock is not enforced');
  }
  if (!Number.isFinite(keyRotDays) || keyRotDays <= 0 || keyRotDays > 90) {
    violations.push('Orbital SDLS key rotation interval must be between 1 and 90 days');
  }
  if (!/^[0-9a-f]{64}$/i.test(String(asset.goldenFswSha256 || ''))) {
    violations.push('Valid 64-hex SHA-256 golden flight/ground software digest is required');
  }

  return {
    compliant: violations.length === 0,
    violations,
  };
}

function evaluateSpaceAuditCompliance(audit) {
  const violations = [];
  if (Number(audit.unauthenticatedTcPaths) !== 0) {
    violations.push(`Detected ${audit.unauthenticatedTcPaths} unauthenticated Telecommand (TC) path(s); zero permitted`);
  }
  if (Number(audit.mocDirectInternetPaths) !== 0) {
    violations.push(`Detected ${audit.mocDirectInternetPaths} direct internet path(s) into MOC command enclave; zero permitted`);
  }
  if (Number(audit.sdlsKeyCoveragePct) < 100) {
    violations.push(`CCSDS SDLS key coverage is ${audit.sdlsKeyCoveragePct}% (must be 100%)`);
  }
  if (!audit.rfAnomalyDetectionEnabled) {
    violations.push('RF spectrum jamming/spoofing anomaly telemetry is not enabled');
  }
  if (!audit.safeModeAutonomousFallbackTested) {
    violations.push('Autonomous spacecraft safe-mode fallback drill has not been verified');
  }
  if (!Number.isFinite(Number(audit.telemetryLogRetentionMonths)) || Number(audit.telemetryLogRetentionMonths) < 36) {
    violations.push('Forensic command & telemetry log retention must be >= 36 months');
  }
  if (!/^[0-9a-f]{64}$/i.test(String(audit.goldenGroundConfigSha256 || ''))) {
    violations.push('Valid 64-hex SHA-256 golden ground-segment baseline digest is required');
  }
  return {
    compliant: violations.length === 0,
    violations,
  };
}

function evaluateUplinkPackageCompliance(pkg) {
  const violations = [];
  const pType = String(pkg.packageType || '').toUpperCase();
  if (!VALID_UPLINK_TYPES.has(pType)) {
    violations.push(`Unsupported uplink packageType "${pkg.packageType}"`);
  }
  if (!pkg.sdlsSignedFrameVerified) {
    violations.push('CCSDS SDLS signed telecommand frame verification failed or missing');
  }
  if (!pkg.dualPartitionRollbackReady) {
    violations.push('Dual-partition on-orbit flight software rollback protection is not verified');
  }
  if (!pkg.hardwareInLoopSimPassed) {
    violations.push('FlatSat / Hardware-in-the-Loop (HIL) regression test has not passed');
  }
  if (!Number.isFinite(Number(pkg.cleanBuildKioskEngines)) || Number(pkg.cleanBuildKioskEngines) < 2) {
    violations.push('Clean-room air-gapped uplink build verification requires >= 2 independent scan engines');
  }
  if (!/^[0-9a-f]{64}$/i.test(String(pkg.goldenPayloadSha256 || ''))) {
    violations.push('Valid 64-hex SHA-256 uplink payload digest is required');
  }
  if (String(pkg.patchStatus || '').toUpperCase() === 'MITIGATED_COMPENSATING') {
    if (!pkg.compensatingControls || String(pkg.compensatingControls).trim().length < 12) {
      violations.push('MITIGATED_COMPENSATING uplink requires documented deterministic compensating controls (>=12 chars)');
    }
  }
  return {
    compliant: violations.length === 0,
    violations,
  };
}

function evaluateVendorCompliance(vendor) {
  const violations = [];
  if (!vendor.sbomProvided) {
    violations.push('Space-grade bus/payload Software Bill of Materials (SBOM) not provided');
  }
  if (!vendor.sdlsComplianceAttested) {
    violations.push('CCSDS 355.0-B-2 SDLS / FIPS 140-3 crypto attestation missing');
  }
  if (!vendor.supplyChainProvenanceVerified) {
    violations.push('Radiation-hardened component & ITAR/EU supply-chain provenance not verified');
  }
  const noticeHrs = Number(vendor.breachNoticeHours);
  if (!Number.isFinite(noticeHrs) || noticeHrs <= 0 || noticeHrs > 24) {
    violations.push('Vendor cyber incident notification SLA must be <= 24 hours');
  }
  return {
    compliant: violations.length === 0,
    violations,
  };
}

function evaluateIncidentClock(incident, nowMs = Date.now()) {
  const severity = String(incident.severity || 'RF_JAMMING_SPOOFING').toUpperCase();
  const slaHours = INCIDENT_SEVERITY_HOURS[severity] || 24;
  const detectedMs = new Date(incident.detectedAt || incident.createdAt || nowMs).getTime();
  const deadlineMs = detectedMs + slaHours * 3600 * 1000;
  const notified = Boolean(incident.regulatorNotifiedAt);
  const closed = String(incident.status || '').toUpperCase() === 'CLOSED';
  const remainingMinutes = Math.round((deadlineMs - nowMs) / 60000);
  const isOverdue = !notified && !closed && nowMs > deadlineMs;
  return {
    severity,
    slaHours,
    deadlineAt: new Date(deadlineMs).toISOString(),
    remainingMinutes,
    isOverdue,
    regulatorNotified: notified,
  };
}

function calculateSpaceExposure(mission, context = {}) {
  // Exact BigInt USD exposure modeling:
  // 1) Transponder / Constellation Outage SLA Credit Exposure (hourly revenue * estimated recovery hours)
  // 2) US FCC 47 CFR Part 25 Civil Forfeiture ($24,496/day up to $183,718 per violation + $150,000 per non-deorbit-compliant spacecraft)
  // 3) EU Space Act / NIS2 Administrative Fine Baseline ($10,800,000 cap for severe persistent non-compliance in EU jurisdiction)
  // 4) Unauthenticated TC Hijack Hull-Loss Deductible Risk ($2,500,000 per non-compliant spacecraft asset)
  const satCount = BigInt(Math.max(1, Math.floor(Number(mission.spacecraftCount || 1))));
  const hourlyRev = BigInt(Math.max(0, Math.floor(Number(mission.transponderHourlyRevenueUsd || 18000))));
  const nonCompliantControls = BigInt(Math.max(0, Number(context.nonCompliantControls || 0)));
  const nonCompliantAssets = BigInt(Math.max(0, Number(context.nonCompliantAssets || 0)));
  const overdueIncidents = BigInt(Math.max(0, Number(context.overdueIncidents || 0)));
  const deorbitNonCompliant = mission.deorbit5YearCompliant === false;

  const outageHours = (nonCompliantControls * 6n) + (nonCompliantAssets * 12n) + (overdueIncidents * 24n);
  const transponderOutageSlaUsd = hourlyRev * outageHours;

  const fccDailyForfeiture = 24496n;
  const fccViolationCount = nonCompliantControls + nonCompliantAssets + (overdueIncidents * 2n);
  const fccForfeitureUsd = fccViolationCount * fccDailyForfeiture;
  const fccDeorbitPenaltyUsd = deorbitNonCompliant ? satCount * 150000n : 0n;

  const isEu = String(mission.jurisdiction || '').toUpperCase() === 'EU_SPACE_ACT_ESA';
  const euSpaceActFineUsd = isEu && (nonCompliantControls > 0n || overdueIncidents > 0n)
    ? (nonCompliantControls * 450000n) + (overdueIncidents * 1500000n)
    : 0n;

  const regulatoryPenaltyUsd = fccForfeitureUsd + fccDeorbitPenaltyUsd + euSpaceActFineUsd;
  const tcHijackHullRiskUsd = nonCompliantAssets * 2500000n;
  const totalExposureUsd = transponderOutageSlaUsd + regulatoryPenaltyUsd + tcHijackHullRiskUsd;

  return {
    transponderOutageSlaUsd: transponderOutageSlaUsd.toString(),
    fccForfeitureUsd: fccForfeitureUsd.toString(),
    fccDeorbitPenaltyUsd: fccDeorbitPenaltyUsd.toString(),
    euSpaceActFineUsd: euSpaceActFineUsd.toString(),
    regulatoryPenaltyUsd: regulatoryPenaltyUsd.toString(),
    tcHijackHullRiskUsd: tcHijackHullRiskUsd.toString(),
    totalExposureUsd: totalExposureUsd.toString(),
  };
}

module.exports = {
  VALID_JURISDICTIONS,
  VALID_ORBITAL_REGIMES,
  VALID_SEGMENT_TYPES,
  APPROVED_SDLS_SUITES,
  NON_WAIVABLE_CONTROL_CODES,
  MANDATORY_CONTROLS_CATALOG,
  INCIDENT_SEVERITY_HOURS,
  VALID_UPLINK_TYPES,
  validateNoradCatId,
  validateCosparId,
  validateSpaceFilingId,
  classifyMissionTier,
  evaluateSpaceAssetCompliance,
  evaluateSpaceAuditCompliance,
  evaluateUplinkPackageCompliance,
  evaluateVendorCompliance,
  evaluateIncidentClock,
  calculateSpaceExposure,
};
