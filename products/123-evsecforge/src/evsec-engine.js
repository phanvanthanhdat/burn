'use strict';

const EV_DOMAINS = [
  'HIGHWAY_DCFC_CORRIDOR',
  'MEGAWATT_TRUCK_MCS',
  'V2G_UTILITY_AGGREGATOR',
  'FLEET_DEPOT_CHARGING',
  'PUBLIC_AC_HUB',
  'CHARGER_OEM_CSMS_CLOUD',
];

const EV_REGIONS = [
  'US_NEVI_23CFR680',
  'EU_AFIR_NIS2_ENERGY',
  'UK_PCPR_2023',
  'APAC_OCPP_GRID',
  'GLOBAL_ISO15118_MULTI',
];

const CHARGER_TIERS = ['DCFC_150KW', 'DCFC_350KW', 'MCS_1MW', 'V2G_BIDIRECTIONAL', 'AC_22KW'];

const ALLOWED_PKI_ALGORITHMS = new Set(['ECDSA_P256', 'ECDSA_P384', 'ED25519']);

const MANDATORY_CONTROLS = [
  {
    code: 'OCPP-TLS-1',
    pillar: 'OCPP_SECURITY_PROFILE',
    title: 'OCPP 2.0.1 / 2.1 Security Profile 3 Mutual TLS (mTLS) Client Certificates',
    clause: 'OCPP 2.0.1 Part 2 §A.2 Security Profile 3',
    nonWaivable: true,
  },
  {
    code: 'OCPP-TLS-2',
    pillar: 'OCPP_SECURITY_PROFILE',
    title: 'OCPP SecurityEventNotification SIEM Streaming & Credential Brute-Force Lockout',
    clause: 'OCPP 2.0.1 Security Logging',
    nonWaivable: false,
  },
  {
    code: 'PNC-PKI-1',
    pillar: 'ISO15118_PKI_V2G',
    title: 'ISO 15118-20 V2G Root / MO / CPO Sub-CA Pinning & OCSP Stapling Continuity',
    clause: 'ISO 15118-20 §7.7 PKI & OCSP',
    nonWaivable: false,
  },
  {
    code: 'PNC-PKI-2',
    pillar: 'ISO15118_PKI_V2G',
    title: 'TPM 2.0 / HSM Private Key Protection & Contract Certificate Revocation',
    clause: 'ISO 15118-20 §7.9 Hardware Root of Trust',
    nonWaivable: false,
  },
  {
    code: 'FW-OTA-1',
    pillar: 'SIGNED_FIRMWARE_OTA',
    title: 'Cryptographically Signed Charger Firmware (SignedUpdateFirmware) & Secure Boot',
    clause: 'OCPP 2.0.1 §L01 / EU CRA Essential Security',
    nonWaivable: true,
  },
  {
    code: 'FW-OTA-2',
    pillar: 'SIGNED_FIRMWARE_OTA',
    title: 'Deterministic Firmware Rollback & Cellular/Ethernet Management Plane Isolation',
    clause: 'NIST IR 8473 / EVSE OTA Hardening',
    nonWaivable: false,
  },
  {
    code: 'NEVI-UP-1',
    pillar: 'AFIR_NEVI_UPTIME_PAY',
    title: '23 CFR §680.116 >=97% (UK PCPR >=99%) Annual Charger Uptime Telemetry SLA',
    clause: '23 CFR §680.116(b) / UK PCPR 2023 Reg. 7',
    nonWaivable: false,
  },
  {
    code: 'NEVI-UP-2',
    pillar: 'AFIR_NEVI_UPTIME_PAY',
    title: 'Contactless Ad-Hoc Payment Terminal Anti-Skimming & EU AFIR Price Transparency',
    clause: 'EU 2023/1804 Art. 5 / 23 CFR §680.106(f)',
    nonWaivable: false,
  },
  {
    code: 'V2G-GRD-1',
    pillar: 'V2G_GRID_DER_SAFETY',
    title: 'IEEE 2030.5 / V2G Bidirectional Frequency-Ramp & Coordinated-Demand-Attack Limiter',
    clause: 'IEEE 2030.5 / ISO 15118-20 BPT',
    nonWaivable: false,
  },
  {
    code: 'V2G-GRD-2',
    pillar: 'V2G_GRID_DER_SAFETY',
    title: 'Local Emergency Stop & Autonomous Load-Shedding Failsafe on CSMS Loss',
    clause: 'IEC 61851-1 / Grid-Edge Failsafe',
    nonWaivable: false,
  },
  {
    code: 'EV-INC-1',
    pillar: 'GRID_INCIDENT_REPORTING',
    title: '24h EU NIS2 Energy CSIRT / US DOE OE-417 & CISA Cyber-Grid Incident Notice',
    clause: 'EU NIS2 Art. 23 / DOE Form OE-417',
    nonWaivable: true,
  },
  {
    code: 'EV-INC-2',
    pillar: 'GRID_INCIDENT_REPORTING',
    title: 'Annual EVSE Penetration Test, Physical Tamper-Switch Audit & Grid Tabletop Drill',
    clause: '23 CFR §680.106(h) / ISO 27019',
    nonWaivable: false,
  },
];

const NON_WAIVABLE_CODES = new Set(MANDATORY_CONTROLS.filter((c) => c.nonWaivable).map((c) => c.code));

function validateEvseId(raw) {
  const value = String(raw || '').trim().toUpperCase();
  const match = value.match(/^([A-Z]{2})\*?([A-Z0-9]{3})\*?E([A-Z0-9*]{1,30})$/);
  if (!match) {
    return {
      valid: false,
      value,
      reason: 'ISO 15118 / eMI3 EVSE ID must match CC*OOO*E<outlet> (e.g. US*EVC*E104209*1 or DE*ION*E882104*2)',
    };
  }
  return {
    valid: true,
    value,
    countryCode: match[1],
    operatorId: match[2],
    powerOutletId: match[3],
  };
}

function validateEmaid(raw) {
  const value = String(raw || '').trim().toUpperCase();
  const match = value.match(/^([A-Z]{2})-?([A-Z0-9]{3})-?([A-Z0-9]{9})(?:-?([A-Z0-9]))?$/);
  if (!match) {
    return {
      valid: false,
      value,
      reason: 'ISO 15118 eMAID must match CC-PPP-IIIIIIIII[-C] (e.g. US-EMP-C12345678-X or DE-HUB-987654321)',
    };
  }
  return {
    valid: true,
    value,
    countryCode: match[1],
    emspProviderId: match[2],
    contractInstance: match[3],
    checkDigit: match[4] || null,
  };
}

function validateStationRegistryId(raw) {
  const value = String(raw || '').trim().toUpperCase();
  const nevi = value.match(/^NEVI-([A-Z]{2})-(I\d{1,3}|US\d{1,3})-(\d{4})$/);
  if (nevi) {
    return {
      valid: true,
      value,
      scheme: 'US_NEVI_CORRIDOR_23CFR680',
      stateCode: nevi[1],
      corridor: nevi[2],
      siteNumber: nevi[3],
    };
  }
  const afir = value.match(/^AFIR-([A-Z]{2})-([A-Z0-9]{4,8})$/);
  if (afir) {
    return {
      valid: true,
      value,
      scheme: 'EU_AFIR_NAP_2023_1804',
      countryCode: afir[1],
      napId: afir[2],
    };
  }
  const uk = value.match(/^UKPCPR-([A-Z0-9]{4,10})$/);
  if (uk) {
    return {
      valid: true,
      value,
      scheme: 'UK_PCPR_2023_REGISTRY',
      siteNumber: uk[1],
    };
  }
  return {
    valid: false,
    value,
    reason: 'Station Registry ID must match NEVI-ST-I##-NNNN, AFIR-CC-XXXXXX, or UKPCPR-XXXXXX',
  };
}

function evaluateEvseAssetCompliance(asset, station) {
  const reasons = [];
  const evRegion = String((asset && asset.evRegion) || (station && station.evRegion) || 'US_NEVI_23CFR680').toUpperCase();
  const minUptimeBps = evRegion === 'UK_PCPR_2023' ? 9900 : 9700;

  const profile = Number(asset.ocppSecurityProfile || 0);
  if (profile < 3) {
    reasons.push(`OCPP_PROFILE_3_MTLS_REQUIRED: OCPP Security Profile ${profile} rejected; Profile 3 (mTLS) is mandatory`);
  }
  const tls = String(asset.tlsVersion || '').toUpperCase();
  if (tls !== 'TLSV1.3' && tls !== 'TLSV1.2') {
    reasons.push(`WEAK_TLS_VERSION: Charger TLS "${asset.tlsVersion || 'NONE'}" must be TLSv1.2 or TLSv1.3`);
  }
  if (!asset.iso15118PkiValid) {
    reasons.push('ISO15118_PKI_CHAIN_INVALID: V2G Root / Sub-CA Plug&Charge certificate chain validation failed');
  }
  if (!asset.ocspStaplingEnabled) {
    reasons.push('OCSP_STAPLING_DISABLED: ISO 15118-20 requires live OCSP stapling for contract revocation checks');
  }
  if (!asset.tpm2HsmEnabled) {
    reasons.push('TPM2_HSM_MISSING: Charger private keys must be protected in TPM 2.0 or FIPS 140-3 HSM');
  }
  if (!asset.signedFirmwareBootVerified) {
    reasons.push('UNSIGNED_FIRMWARE_BOOT: Charger secure boot / signed firmware attestation is required');
  }
  if (!asset.tamperSwitchSealed) {
    reasons.push('PHYSICAL_TAMPER_SWITCH_OPEN: Charger enclosure physical tamper-detection switch is unsealed');
  }
  if (!asset.paymentTerminalAntiSkimVerified) {
    reasons.push('PAYMENT_TERMINAL_SKIM_UNVERIFIED: Contactless ad-hoc payment terminal anti-skimming check required');
  }
  const uptimeBps = Number(asset.uptimeBps ?? 0);
  if (uptimeBps < minUptimeBps) {
    reasons.push(`UPTIME_SLA_BREACHED: Measured uptime ${(uptimeBps / 100).toFixed(2)}% below ${(minUptimeBps / 100).toFixed(2)}% statutory floor`);
  }
  const unpatched = Number(asset.unpatchedCriticalCveCount || 0);
  if (unpatched > 0) {
    reasons.push(`UNPATCHED_CRITICAL_EVSE_CVES: ${unpatched} unpatched critical CVE(s) on charger controller`);
  }
  const certDays = Number(asset.certDaysRemaining ?? 0);
  if (certDays < 30) {
    reasons.push(`MTLS_CERT_EXPIRING_SOON: Charger mTLS/V2G cert expires in ${certDays}d (<30d rotation floor)`);
  }

  return {
    compliant: reasons.length === 0,
    reasons,
    minUptimeBps,
    evRegion,
  };
}

function evaluateEvAuditCompliance(audit) {
  const reasons = [];
  const daysAgo = Number(audit.conductedWithinDays ?? 999);
  if (daysAgo > 365) {
    reasons.push(`ANNUAL_EVSE_AUDIT_OVERDUE: Conducted ${daysAgo}d ago (>365d annual cadence)`);
  }
  if (!audit.mtlsDowngradeTestBlocked) {
    reasons.push('MTLS_DOWNGRADE_VULNERABLE: OCPP Profile 3 -> Profile 1/2 downgrade attempt was not blocked');
  }
  if (!audit.canBusIsolationVerified) {
    reasons.push('CAN_BUS_ISOLATION_FAILED: Power-module CAN bus not isolated from cellular/payment network');
  }
  if (!audit.v2gRampLimiterTested) {
    reasons.push('V2G_RAMP_LIMITER_UNTESTED: Bidirectional V2G frequency-ramp limiter test required');
  }
  if (!audit.skimmingInspectionPassed) {
    reasons.push('PAYMENT_SKIMMING_INSPECTION_FAILED: Physical EMV/NFC reader tamper inspection failed');
  }
  const openCrit = Number(audit.openCriticalFindings || 0);
  if (openCrit > 0) {
    reasons.push(`OPEN_CRITICAL_EV_FINDINGS: ${openCrit} unresolved critical pentest/audit finding(s)`);
  }
  return {
    compliant: reasons.length === 0,
    reasons,
  };
}

function evaluateFirmwareOrPkiCompliance(record) {
  const reasons = [];
  const kind = String(record.recordType || 'SIGNED_FIRMWARE_OTA').toUpperCase();

  if (kind === 'PKI_CERT_ROTATION') {
    if (!record.certChainValidated) {
      reasons.push('PKI_CHAIN_UNVALIDATED: V2G Root -> Sub-CA -> Leaf certificate chain verification required');
    }
    if (!record.ocspResponderReachable) {
      reasons.push('OCSP_RESPONDER_UNREACHABLE: Live OCSP responder availability required for ISO 15118-20');
    }
    const alg = String(record.keyAlgorithm || '').toUpperCase();
    if (!ALLOWED_PKI_ALGORITHMS.has(alg)) {
      reasons.push(`WEAK_PKI_ALGORITHM: Algorithm "${alg || 'NONE'}" rejected; use ECDSA_P256, ECDSA_P384, or ED25519`);
    }
    const validityDays = Number(record.validityDays ?? 999);
    if (validityDays < 1 || validityDays > 398) {
      reasons.push(`CERT_VALIDITY_EXCESSIVE: Leaf certificate validity ${validityDays}d exceeds 398d ceiling`);
    }
    if (!record.dualControlCeremonyWitnessed) {
      reasons.push('PKI_CEREMONY_UNWITNESSED: Dual-control key ceremony witness required');
    }
    return { compliant: reasons.length === 0, reasons, recordType: kind };
  }

  // SIGNED_FIRMWARE_OTA
  if (!record.signatureVerified) {
    reasons.push('FIRMWARE_SIGNATURE_INVALID: OCPP SignedUpdateFirmware cryptographic signature check failed');
  }
  if (!record.secureBootCompatible) {
    reasons.push('SECURE_BOOT_INCOMPATIBLE: Firmware manifest fails charger hardware secure boot policy');
  }
  if (!record.rollbackImageVerified) {
    reasons.push('ROLLBACK_IMAGE_UNVERIFIED: Verified golden rollback firmware image required before fleet OTA');
  }
  const sev = String(record.cveSeverity || 'CRITICAL').toUpperCase();
  const ageDays = Number(record.patchAgeDays ?? 0);
  const slaDays = sev === 'KEV' ? 15 : sev === 'CRITICAL' ? 30 : 90;
  if (ageDays > slaDays) {
    reasons.push(`EVSE_OTA_PATCH_SLA_BREACHED: ${sev} vulnerability age ${ageDays}d exceeds ${slaDays}d SLA`);
  }
  const canaryPct = Number(record.canaryRolloutPct ?? 0);
  if (canaryPct < 1 || canaryPct > 25) {
    reasons.push(`CANARY_ROLLOUT_OUT_OF_RANGE: Fleet OTA canary ring must be 1-25% (got ${canaryPct}%)`);
  }
  const avEngines = Number(record.offlineAvEngines || 0);
  if (avEngines < 2) {
    reasons.push(`OFFLINE_FIRMWARE_SCAN_INSUFFICIENT: Firmware bundle requires >=2 offline AV scans (got ${avEngines})`);
  }
  return { compliant: reasons.length === 0, reasons, recordType: 'SIGNED_FIRMWARE_OTA', slaDays };
}

function evaluateEvIncidentDeadlines(incident) {
  const detectedMs = new Date(incident.detectedAt || Date.now()).getTime();
  const type = String(incident.incidentType || 'COORDINATED_V2G_LOAD_ATTACK').toUpperCase();

  let utilityTsoHours = 1;
  let nis2CisaHours = 24;
  let fullReportHours = 72;

  if (type === 'CSMS_MTLS_PKI_COMPROMISE') {
    utilityTsoHours = 4;
    nis2CisaHours = 24;
    fullReportHours = 72;
  } else if (type === 'PAYMENT_TERMINAL_SKIMMING') {
    utilityTsoHours = 24;
    nis2CisaHours = 24;
    fullReportHours = 72;
  } else if (type === 'NEVI_UPTIME_SLA_BREACH') {
    utilityTsoHours = 24;
    nis2CisaHours = 24;
    fullReportHours = 168;
  }

  const utilityDeadlineAt = new Date(detectedMs + utilityTsoHours * 3600 * 1000).toISOString();
  const nis2CisaDeadlineAt = new Date(detectedMs + nis2CisaHours * 3600 * 1000).toISOString();
  const fullReportDeadlineAt = new Date(detectedMs + fullReportHours * 3600 * 1000).toISOString();

  return {
    incidentType: type,
    utilityTsoHours,
    utilityDeadlineAt,
    nis2CisaDeadlineAt,
    fullReportDeadlineAt,
  };
}

function computeEvExposure(station, openBlockersCount, openIncidentsCount) {
  const blockers = BigInt(Math.max(0, Number(openBlockersCount || 0)));
  const incidents = BigInt(Math.max(0, Number(openIncidentsCount || 0)));
  const dailyRevCents = BigInt(String(station.dailyChargingRevenueCents || '1850000')); // $18,500/day
  const outageDays = BigInt(Math.max(1, Number(station.estimatedOutageDays || 4)));
  const neviGrantCents = BigInt(String(station.neviGrantAtRiskCents || '25000000')); // $250,000 federal NEVI grant

  const grantClawbackCents = blockers > 0n || incidents > 0n ? neviGrantCents : 0n;
  const outageRevenueLossCents = blockers > 0n || incidents > 0n ? dailyRevCents * outageDays : 0n;

  const isEuOrGlobal =
    station.evRegion === 'EU_AFIR_NIS2_ENERGY' || station.evRegion === 'GLOBAL_ISO15118_MULTI';
  const annualRevenueCents = BigInt(String(station.annualRevenueCents || '60000000000')); // $600M default
  const twoPctRev = (annualRevenueCents * 2n) / 100n;
  const tenMillionCents = 1000000000n;
  const euNis2ReserveCents =
    isEuOrGlobal && (blockers > 0n || incidents > 0n)
      ? twoPctRev > tenMillionCents
        ? twoPctRev
        : tenMillionCents
      : 0n;

  const totalExposureCents = grantClawbackCents + outageRevenueLossCents + euNis2ReserveCents;
  return {
    grantClawbackCents: grantClawbackCents.toString(),
    outageRevenueLossCents: outageRevenueLossCents.toString(),
    euNis2ReserveCents: euNis2ReserveCents.toString(),
    totalExposureCents: totalExposureCents.toString(),
    totalExposureUsd: formatCentsUsd(totalExposureCents),
  };
}

function formatCentsUsd(centsBigInt) {
  const neg = centsBigInt < 0n;
  const abs = neg ? -centsBigInt : centsBigInt;
  const dollars = abs / 100n;
  const cents = abs % 100n;
  const formattedDollars = dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${neg ? '-' : ''}$${formattedDollars}.${cents.toString().padStart(2, '0')}`;
}

module.exports = {
  EV_DOMAINS,
  EV_REGIONS,
  CHARGER_TIERS,
  ALLOWED_PKI_ALGORITHMS,
  MANDATORY_CONTROLS,
  NON_WAIVABLE_CODES,
  validateEvseId,
  validateEmaid,
  validateStationRegistryId,
  evaluateEvseAssetCompliance,
  evaluateEvAuditCompliance,
  evaluateFirmwareOrPkiCompliance,
  evaluateEvIncidentDeadlines,
  computeEvExposure,
  formatCentsUsd,
};
