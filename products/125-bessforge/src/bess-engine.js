'use strict';

const BESS_DOMAINS = [
  'UTILITY_SCALE_GRID_BESS',
  'SOLAR_PLUS_STORAGE_HYBRID',
  'COMMERCIAL_MICROGRID_ESS',
  'PEAKER_REPLACEMENT_BESS',
  'SUBSTATION_CO_LOCATED_BESS',
  'OEM_CONTAINER_FACTORY_FAT',
];

const BESS_REGIONS = [
  'US_NFPA855_IEEE1547',
  'EU_BATREG_IEC62933_NIS2',
  'UK_PAS63100_DESNZ',
  'AU_AEMO_AS5139',
  'GLOBAL_MULTIGRID_BESS',
];

const CHEMISTRY_TIERS = [
  'LFP_CONTAINER_4MWH',
  'NMC_ENCLOSURE_2MWH',
  'SODIUM_ION_CONTAINER',
  'FLOW_VANADIUM_ESS',
  'LTO_HIGH_CRATE_BESS',
];

const ALLOWED_INVERTER_PROTOCOLS = new Set([
  'IEEE_2030_5_MTLS',
  'DNP3_SAV5_TLS',
  'IEC61850_TLS',
]);

const MANDATORY_CONTROLS = [
  {
    code: 'BESS-TR-1',
    pillar: 'THERMAL_RUNAWAY_UL9540A',
    title: 'UL 9540 Listing & UL 9540A Unit/Installation Thermal Runaway Propagation Clearance',
    clause: 'NFPA 855 §4.1.5 / UL 9540A Ed. 4',
    nonWaivable: true,
  },
  {
    code: 'BESS-TR-2',
    pillar: 'THERMAL_RUNAWAY_UL9540A',
    title: 'Continuous Cell-Level BMS Voltage/Temperature Telemetry & Automated DC Contactor Trip',
    clause: 'NFPA 855 §4.6 / UL 1973',
    nonWaivable: false,
  },
  {
    code: 'BESS-GAS-1',
    pillar: 'GAS_DEFLAGRATION_NFPA68_69',
    title: 'Off-Gas (H2/CO/VOC) Detection <=25% LFL & NFPA 68/69 Deflagration Venting/Exhaust Interlock',
    clause: 'NFPA 855 §4.9 / NFPA 68 & 69',
    nonWaivable: true,
  },
  {
    code: 'BESS-GAS-2',
    pillar: 'GAS_DEFLAGRATION_NFPA68_69',
    title: 'NFPA 855 Container Separation Distance (>=10 ft or >=3 ft UL 9540A-Justified) & Fire Barrier',
    clause: 'NFPA 855 §4.4.3 / IFC §1207.7',
    nonWaivable: false,
  },
  {
    code: 'BESS-FD-1',
    pillar: 'FIRE_DEPT_DISCONNECT_ERP',
    title: 'Hardwired External Emergency Fire-Department Disconnect Switch & Manual E-Stop Isolation',
    clause: 'NFPA 855 §4.3.6 / IFC §1207.5.5',
    nonWaivable: true,
  },
  {
    code: 'BESS-FD-2',
    pillar: 'FIRE_DEPT_DISCONNECT_ERP',
    title: 'AHJ-Approved Hazard Mitigation Analysis (HMA), ERP & Annual Fire-Department Tabletop Drill',
    clause: 'NFPA 855 §4.1.4 & §4.3.2',
    nonWaivable: false,
  },
  {
    code: 'BESS-OT-1',
    pillar: 'INVERTER_OT_CYBER_IEEE1547',
    title: 'IEEE 1547.3-2023 Inverter/EMS Mutual TLS (mTLS) & Authenticated DNP3-SAv5 / IEEE 2030.5',
    clause: 'IEEE 1547.3-2023 §6.3 / IEC 62443-3-3',
    nonWaivable: true,
  },
  {
    code: 'BESS-OT-2',
    pillar: 'INVERTER_OT_CYBER_IEEE1547',
    title: 'BMS-to-EMS Firewall Segmentation & Cryptographically Signed Inverter/BMS Firmware Boot',
    clause: 'IEEE 1547.3 §7.4 / NERC CIP-005',
    nonWaivable: false,
  },
  {
    code: 'BESS-GRD-1',
    pillar: 'GRID_RIDE_THROUGH_IEEE1547',
    title: 'IEEE 1547-2018 Category III Voltage/Frequency Ride-Through & Anti-Islanding Protection',
    clause: 'IEEE 1547-2018 §6.4 & §8.1 / NERC PRC-024',
    nonWaivable: false,
  },
  {
    code: 'BESS-GRD-2',
    pillar: 'GRID_RIDE_THROUGH_IEEE1547',
    title: 'Autonomous Fail-Safe Ramp-Down & Island-Mode Protection on SCADA/EMS Comms Loss',
    clause: 'IEEE 1547.3 §8.2 / IEC 62933-5-2',
    nonWaivable: false,
  },
  {
    code: 'BESS-INC-1',
    pillar: 'INCIDENT_THERMAL_CYBER_REPORTING',
    title: '15-Min AHJ Fire-Dept Notification & 1h E-ISAC / 24h DOE OE-417 / EU NIS2 Energy Notice',
    clause: 'NFPA 855 §4.3 / DOE OE-417 / EU NIS2 Art. 23',
    nonWaivable: true,
  },
  {
    code: 'BESS-INC-2',
    pillar: 'INCIDENT_THERMAL_CYBER_REPORTING',
    title: 'Post-Thermal/Cyber Forensics, Water-Runoff Containment & AHJ Re-Commissioning Sign-Off',
    clause: 'NFPA 855 §4.1.6 / IFC §1207.5.7',
    nonWaivable: false,
  },
];

const NON_WAIVABLE_CODES = new Set(MANDATORY_CONTROLS.filter((c) => c.nonWaivable).map((c) => c.code));

function validateUl9540aReportId(raw) {
  const value = String(raw || '').trim().toUpperCase();
  const match = value.match(/^UL9540A-(CELL|MOD|UNIT|INST)-(20\d{2})-(\d{4,6})$/);
  if (!match) {
    return {
      valid: false,
      value,
      reason: 'UL 9540A Report ID must match UL9540A-(CELL|MOD|UNIT|INST)-YYYY-NNNN (e.g. UL9540A-UNIT-2026-0920)',
    };
  }
  return {
    valid: true,
    value,
    testLevel: match[1],
    testYear: Number(match[2]),
    reportNumber: match[3],
  };
}

function validateInterconnectionId(raw) {
  const value = String(raw || '').trim().toUpperCase();
  const iso = value.match(/^(CAISO|ERCOT|PJM|MISO|NYISO|ISONE|SPP)-Q(20\d{2})-(\d{3,5})$/);
  if (iso) {
    return {
      valid: true,
      value,
      scheme: 'US_ISO_RTO_QUEUE',
      gridOperator: iso[1],
      queueYear: Number(iso[2]),
      queuePosition: iso[3],
    };
  }
  const eia = value.match(/^EIA-(\d{5})-BESS(\d{1,3})$/);
  if (eia) {
    return {
      valid: true,
      value,
      scheme: 'US_EIA_860_BESS',
      plantCode: eia[1],
      generatorNumber: eia[2],
    };
  }
  const intl = value.match(/^(ENTSOE|NESO|AEMO)-BESS-([A-Z0-9]{4,10})$/);
  if (intl) {
    return {
      valid: true,
      value,
      scheme: 'INTL_TSO_BESS_REGISTRY',
      gridOperator: intl[1],
      facilityCode: intl[2],
    };
  }
  return {
    valid: false,
    value,
    reason: 'Interconnection ID must match ISO-QYYYY-NNNN (e.g. ERCOT-Q2026-0418), EIA-NNNNN-BESSNN, or (ENTSOE|NESO|AEMO)-BESS-XXXXXX',
  };
}

function validateAhjPermitId(raw) {
  const value = String(raw || '').trim().toUpperCase();
  const ahj = value.match(/^AHJ-([A-Z]{2})-([A-Z0-9]{2,6})-(\d{4,6})$/);
  if (ahj) {
    return {
      valid: true,
      value,
      scheme: 'NFPA855_AHJ_FIRE_PERMIT',
      jurisdictionCode: ahj[1],
      authorityCode: ahj[2],
      permitNumber: ahj[3],
    };
  }
  const ifc = value.match(/^IFC1207-([A-Z]{2})-(\d{4,6})$/);
  if (ifc) {
    return {
      valid: true,
      value,
      scheme: 'IFC_1207_ESS_PERMIT',
      jurisdictionCode: ifc[1],
      permitNumber: ifc[2],
    };
  }
  return {
    valid: false,
    value,
    reason: 'AHJ Fire Permit ID must match AHJ-CC-AUTH-NNNNNN (e.g. AHJ-TX-TRAV-202601) or IFC1207-ST-NNNNN',
  };
}

function evaluateBessUnitCompliance(unit, site) {
  const reasons = [];
  const bessRegion = String((unit && unit.bessRegion) || (site && site.bessRegion) || 'US_NFPA855_IEEE1547').toUpperCase();

  if (!unit.ul9540Listed) {
    reasons.push('UL9540_LISTING_MISSING: Energy storage enclosure must hold active UL 9540 / IEC 62933-5-2 listing');
  }
  if (!unit.ul9540aPropagationCleared) {
    reasons.push('UL9540A_PROPAGATION_UNVERIFIED: UL 9540A unit/installation thermal runaway propagation clearance required');
  }
  const lflPct = Number(unit.offGasDetectorLflPct ?? 100);
  if (!Number.isFinite(lflPct) || lflPct <= 0 || lflPct > 25) {
    reasons.push(`GAS_LFL_THRESHOLD_EXCEEDED: H2/CO off-gas alarm/exhaust trip set at ${lflPct}% LFL (NFPA 69/855 max <=25% LFL)`);
  }
  if (!unit.deflagrationControlVerified) {
    reasons.push('NFPA68_69_DEFLAGRATION_MISSING: NFPA 68 deflagration venting or NFPA 69 explosion exhaust interlock required');
  }
  if (!unit.hardwiredFireDisconnectTested) {
    reasons.push('FIRE_DEPT_DISCONNECT_UNTESTED: Hardwired external emergency fire-department disconnect switch must be tested');
  }
  const minSepFt = unit.ul9540aSeparationJustified ? 3 : 10;
  const sepFt = Number(unit.separationDistanceFt ?? NaN);
  if (!Number.isFinite(sepFt) || sepFt < minSepFt) {
    reasons.push(`NFPA855_SEPARATION_VIOLATION: Container spacing ${unit.separationDistanceFt}ft invalid or below ${minSepFt}ft NFPA 855 minimum`);
  }
  const proto = String(unit.ieee1547CyberProtocol || '').toUpperCase();
  if (!ALLOWED_INVERTER_PROTOCOLS.has(proto)) {
    reasons.push(`INSECURE_INVERTER_PROTOCOL: Protocol "${proto || 'NONE'}" rejected; use IEEE_2030_5_MTLS, DNP3_SAV5_TLS, or IEC61850_TLS`);
  }
  const tls = String(unit.tlsVersion || '').toUpperCase();
  if (tls !== 'TLSV1.3' && tls !== 'TLSV1.2') {
    reasons.push(`WEAK_OT_TLS_VERSION: Inverter/EMS TLS "${unit.tlsVersion || 'NONE'}" must be TLSv1.2 or TLSv1.3`);
  }
  if (!unit.bmsEmsSegmented) {
    reasons.push('BMS_EMS_FLAT_NETWORK: BMS safety controller must be firewall-segmented from EMS/SCADA and corporate IT');
  }
  if (!unit.signedFirmwareBootVerified) {
    reasons.push('UNSIGNED_BMS_INVERTER_FIRMWARE: Cryptographically signed secure boot required for BMS & grid-forming inverter');
  }
  if (!unit.ieee1547RideThroughPassed) {
    reasons.push('IEEE1547_RIDE_THROUGH_FAILED: IEEE 1547-2018 Category III voltage/frequency ride-through verification required');
  }
  const unpatched = Number(unit.unpatchedCriticalCveCount ?? 0);
  if (!Number.isFinite(unpatched) || unpatched < 0 || unpatched > 0) {
    reasons.push(`UNPATCHED_CRITICAL_BESS_CVES: Invalid or unpatched critical CVE count (${unit.unpatchedCriticalCveCount}) on BMS/EMS/inverter controller`);
  }
  const certDays = Number(unit.mtlsCertDaysRemaining ?? NaN);
  if (!Number.isFinite(certDays) || certDays < 30) {
    reasons.push(`OT_MTLS_CERT_EXPIRING: Inverter/EMS mTLS certificate expires in ${unit.mtlsCertDaysRemaining}d (<30d rotation floor)`);
  }

  return {
    compliant: reasons.length === 0,
    reasons,
    minSeparationFt: minSepFt,
    bessRegion,
  };
}

function evaluateCommissioningAuditCompliance(audit) {
  const reasons = [];
  const daysAgo = Number(audit.conductedWithinDays ?? NaN);
  if (!Number.isFinite(daysAgo) || daysAgo < 0 || daysAgo > 365) {
    reasons.push(`ANNUAL_AHJ_AUDIT_OVERDUE: Conducted ${audit.conductedWithinDays}d ago (must be 0-365d NFPA 855 annual inspection cadence)`);
  }
  if (!audit.hmaApprovedByAhj) {
    reasons.push('HMA_NOT_AHJ_APPROVED: NFPA 855 Hazard Mitigation Analysis (HMA) must be approved by local Fire Marshal / AHJ');
  }
  if (!audit.fireDeptTabletopCompleted) {
    reasons.push('FIRE_DEPT_DRILL_MISSING: Annual local Fire Department emergency response & thermal runaway drill required');
  }
  if (!audit.emergencyDisconnectLiveTripPassed) {
    reasons.push('EMERGENCY_DISCONNECT_TRIP_FAILED: Physical external Fire-Dept E-Stop live shunt-trip verification failed');
  }
  if (!audit.gasExhaustInterlockTested) {
    reasons.push('GAS_EXHAUST_INTERLOCK_UNTESTED: Off-gas LFL detector -> mechanical exhaust / deflagration interlock test required');
  }
  if (!audit.bmsModbusIsolationTested) {
    reasons.push('BMS_MODBUS_ISOLATION_FAILED: OT pentest confirmed unauthenticated Modbus-TCP / BMS lateral access');
  }
  const openCrit = Number(audit.openCriticalFindings ?? 0);
  if (!Number.isFinite(openCrit) || openCrit < 0 || openCrit > 0) {
    reasons.push(`OPEN_CRITICAL_BESS_FINDINGS: Invalid or unresolved critical fire-safety/OT finding count (${audit.openCriticalFindings})`);
  }
  return {
    compliant: reasons.length === 0,
    reasons,
  };
}

function evaluateFirmwareOrInterlockCompliance(record) {
  const reasons = [];
  const kind = String(record.recordType || 'SIGNED_BMS_INVERTER_OTA').toUpperCase();

  if (kind === 'THERMAL_SAFETY_INTERLOCK_TEST') {
    if (!record.gasSensorCalibrated) {
      reasons.push('GAS_SENSOR_UNCALIBRATED: H2/CO/VOC off-gas sensor span calibration expired or failed');
    }
    const tripMs = Number(record.bmsContactorTripMs ?? 9999);
    if (!Number.isFinite(tripMs) || tripMs <= 0 || tripMs > 2000) {
      reasons.push(`BMS_TRIP_LATENCY_EXCEEDED: BMS thermal contactor trip latency ${tripMs}ms exceeds 2,000ms safety limit`);
    }
    if (!record.firePanelShuntTripVerified) {
      reasons.push('FIRE_PANEL_SHUNT_TRIP_FAILED: FACP-to-BESS hardwired emergency shunt-trip circuit verification failed');
    }
    if (!record.deflagrationVentUnobstructed) {
      reasons.push('DEFLAGRATION_VENT_OBSTRUCTED: NFPA 68 deflagration relief panel clearance obstruction detected');
    }
    if (!record.dualControlWitnessed) {
      reasons.push('INTERLOCK_TEST_UNWITNESSED: Dual-control safety engineer / AHJ witness required for interlock test');
    }
    return { compliant: reasons.length === 0, reasons, recordType: kind };
  }

  // SIGNED_BMS_INVERTER_OTA
  if (!record.signatureVerified) {
    reasons.push('FIRMWARE_SIGNATURE_INVALID: Inverter/BMS OTA cryptographic signature verification failed');
  }
  if (!record.ul9540RevalidationCleared) {
    reasons.push('UL9540_FIRMWARE_REVALIDATION_REQUIRED: BMS safety-firmware update requires UL 9540 / UL 1973 impact clearance');
  }
  if (!record.rollbackImageVerified) {
    reasons.push('ROLLBACK_IMAGE_UNVERIFIED: Verified golden rollback firmware image required before multi-block OTA');
  }
  const sev = String(record.cveSeverity || 'CRITICAL').toUpperCase();
  const ageDays = Number(record.patchAgeDays ?? NaN);
  const slaDays = sev === 'KEV' ? 15 : sev === 'CRITICAL' ? 30 : 90;
  if (!Number.isFinite(ageDays) || ageDays < 0 || ageDays > slaDays) {
    reasons.push(`BESS_OTA_PATCH_SLA_BREACHED: ${sev} vulnerability age ${record.patchAgeDays}d invalid or exceeds ${slaDays}d SLA`);
  }
  const canaryPct = Number(record.canaryBlockPct ?? NaN);
  if (!Number.isFinite(canaryPct) || canaryPct < 1 || canaryPct > 25) {
    reasons.push(`CANARY_BLOCK_OUT_OF_RANGE: BESS OTA canary block ring must be 1-25% (got ${record.canaryBlockPct}%)`);
  }
  const avEngines = Number(record.offlineAvEngines ?? NaN);
  if (!Number.isFinite(avEngines) || avEngines < 2) {
    reasons.push(`OFFLINE_FIRMWARE_SCAN_INSUFFICIENT: Firmware package requires >=2 offline AV scans (got ${record.offlineAvEngines})`);
  }
  return { compliant: reasons.length === 0, reasons, recordType: 'SIGNED_BMS_INVERTER_OTA', slaDays };
}

function evaluateBessIncidentDeadlines(incident) {
  const detectedMs = new Date(incident.detectedAt || Date.now()).getTime();
  if (!Number.isFinite(detectedMs)) {
    const err = new Error('detectedAt must be a valid ISO-8601 timestamp');
    err.status = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }
  const type = String(incident.incidentType || 'THERMAL_RUNAWAY_OFFGAS').toUpperCase();

  let ahjFireHours = 0.25; // 15 minutes for thermal runaway / off-gas
  let utilityIsoHours = 1;
  let doeNis2Hours = 24;
  let fullReportHours = 72;

  if (type === 'INVERTER_EMS_CYBER_INTRUSION') {
    ahjFireHours = 4;
    utilityIsoHours = 1;
    doeNis2Hours = 24;
    fullReportHours = 72;
  } else if (type === 'EMERGENCY_DISCONNECT_FAILURE') {
    ahjFireHours = 1;
    utilityIsoHours = 4;
    doeNis2Hours = 24;
    fullReportHours = 72;
  } else if (type === 'GRID_RIDE_THROUGH_TRIP') {
    ahjFireHours = 24;
    utilityIsoHours = 1;
    doeNis2Hours = 24;
    fullReportHours = 168;
  }

  return {
    incidentType: type,
    ahjFireHours,
    utilityIsoHours,
    ahjFireDeadlineAt: new Date(detectedMs + ahjFireHours * 3600 * 1000).toISOString(),
    utilityIsoDeadlineAt: new Date(detectedMs + utilityIsoHours * 3600 * 1000).toISOString(),
    doeNis2DeadlineAt: new Date(detectedMs + doeNis2Hours * 3600 * 1000).toISOString(),
    fullReportDeadlineAt: new Date(detectedMs + fullReportHours * 3600 * 1000).toISOString(),
  };
}

function computeBessExposure(site, openBlockersCount, openIncidentsCount) {
  const blockers = BigInt(Math.max(0, Number(openBlockersCount || 0)));
  const incidents = BigInt(Math.max(0, Number(openIncidentsCount || 0)));
  const activeRisk = blockers > 0n || incidents > 0n;

  const dailyRevCents = BigInt(String(site.dailyDispatchRevenueCents || '4200000')); // $42,000/day utility dispatch PPA
  const outageDays = BigInt(Math.max(1, Number(site.estimatedOutageDays || 5)));
  const interconnectionLdCents = BigInt(String(site.interconnectionLdCents || '50000000')); // $500,000 PPA/interconnection LD

  const capacityCurtailmentCents = activeRisk ? dailyRevCents * outageDays + interconnectionLdCents : 0n;
  // NFPA 855 / IFC 1207 AHJ Fire-Code stop-work & civil penalty ($25,000/day per outage window)
  const fireSafetyAhjFineCents = activeRisk ? 2500000n * outageDays : 0n;

  const isEuOrGlobal =
    site.bessRegion === 'EU_BATREG_IEC62933_NIS2' || site.bessRegion === 'GLOBAL_MULTIGRID_BESS';
  const annualRevenueCents = BigInt(String(site.annualRevenueCents || '80000000000')); // $800M default IPP portfolio
  const twoPctRev = (annualRevenueCents * 2n) / 100n;
  const tenMillionCents = 1000000000n;
  const fercNercDailyCents = 154452100n; // $1,544,521/day FERC/NERC max statutory civil penalty

  const regulatoryGridReserveCents = activeRisk
    ? isEuOrGlobal
      ? twoPctRev > tenMillionCents
        ? twoPctRev
        : tenMillionCents
      : fercNercDailyCents * (incidents > 0n ? incidents : 1n)
    : 0n;

  const totalExposureCents = capacityCurtailmentCents + fireSafetyAhjFineCents + regulatoryGridReserveCents;
  return {
    capacityCurtailmentCents: capacityCurtailmentCents.toString(),
    fireSafetyAhjFineCents: fireSafetyAhjFineCents.toString(),
    regulatoryGridReserveCents: regulatoryGridReserveCents.toString(),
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

function parseNonNegativeBigIntString(raw, fieldName, fallback) {
  if (raw === undefined || raw === null || raw === '') return String(fallback);
  const str = String(raw).trim();
  if (!/^\d+$/.test(str)) {
    const err = new Error(`${fieldName} must be a non-negative integer cent string`);
    err.status = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }
  return str;
}

function calculateNfpa855EngineeringProfile(input = {}) {
  const chemistryTier = String(input.chemistryTier || 'LFP_CONTAINER_4MWH').toUpperCase();
  const installationType = String(input.installationType || 'OUTDOOR_REMOTE').toUpperCase();
  const validInstallations = new Set(['OUTDOOR_REMOTE', 'OUTDOOR_NEAR_EXPOSURE', 'INDOOR_DEDICATED']);
  if (!validInstallations.has(installationType)) {
    const err = new Error('installationType must be OUTDOOR_REMOTE, OUTDOOR_NEAR_EXPOSURE, or INDOOR_DEDICATED');
    err.status = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }

  const unitEnergyKwh = Number(input.unitEnergyKwh ?? 4000);
  const rawUnitCount = Number(input.unitCount ?? 10);
  const ul9540aLargeScaleTested = Boolean(input.ul9540aLargeScaleTested);
  const containerVolumeCuFt = Number(input.containerVolumeCuFt ?? 2400);
  const proposedSeparationFt = Number(input.proposedSeparationFt ?? 10);
  const exposureDistanceFt = Number(input.exposureDistanceFt ?? 10);
  const voltagePu = Number(input.voltagePu ?? 1.0);

  const regionHint = String(input.bessRegion || '').toUpperCase();
  const inferredNominalHz =
    regionHint === 'EU_BATREG_IEC62933_NIS2' || regionHint === 'UK_PAS63100_DESNZ' || regionHint === 'AU_AEMO_AS5139'
      ? 50
      : 60;
  const nominalFrequencyHz = Number(input.nominalFrequencyHz ?? inferredNominalHz);
  if (nominalFrequencyHz !== 50 && nominalFrequencyHz !== 60) {
    const err = new Error('nominalFrequencyHz must be 50 or 60');
    err.status = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }
  const frequencyHz = Number(input.frequencyHz ?? nominalFrequencyHz);

  if (!Number.isFinite(unitEnergyKwh) || unitEnergyKwh <= 0) {
    const err = new Error('unitEnergyKwh must be a positive finite number');
    err.status = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }
  if (!Number.isFinite(rawUnitCount) || rawUnitCount < 1) {
    const err = new Error('unitCount must be a finite number >= 1');
    err.status = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }
  if (!Number.isFinite(containerVolumeCuFt) || containerVolumeCuFt < 100) {
    const err = new Error('containerVolumeCuFt must be a finite number >= 100');
    err.status = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }
  if (!Number.isFinite(proposedSeparationFt) || proposedSeparationFt < 0) {
    const err = new Error('proposedSeparationFt must be a non-negative finite number');
    err.status = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }
  if (!Number.isFinite(exposureDistanceFt) || exposureDistanceFt < 0) {
    const err = new Error('exposureDistanceFt must be a non-negative finite number');
    err.status = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }
  if (!Number.isFinite(voltagePu) || voltagePu <= 0 || voltagePu > 2.0) {
    const err = new Error('voltagePu must be a finite number in (0, 2.0]');
    err.status = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }
  if (!Number.isFinite(frequencyHz) || frequencyHz <= 0 || frequencyHz > 100) {
    const err = new Error('frequencyHz must be a finite number in (0, 100]');
    err.status = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }
  const unitCount = Math.floor(rawUnitCount);

  const chemistryFactors = {
    LFP_CONTAINER_4MWH: { offGasMultiplier: 1.0, lflGas: 'H2/CO (LFP)', minCfmPerCuFt: 1.0, ventFactor: 0.014 },
    NMC_ENCLOSURE_2MWH: { offGasMultiplier: 1.85, lflGas: 'H2/CO/HF/Hydrocarbons (NMC)', minCfmPerCuFt: 1.6, ventFactor: 0.024 },
    SODIUM_ION_CONTAINER: { offGasMultiplier: 1.15, lflGas: 'H2/CO/CO2 (Na-Ion)', minCfmPerCuFt: 1.1, ventFactor: 0.016 },
    FLOW_VANADIUM_ESS: { offGasMultiplier: 0.4, lflGas: 'Trace H2 (VRFB)', minCfmPerCuFt: 0.5, ventFactor: 0.006 },
    LTO_HIGH_CRATE_BESS: { offGasMultiplier: 0.75, lflGas: 'Low-Rate H2/CO (LTO)', minCfmPerCuFt: 0.85, ventFactor: 0.011 },
  };
  const chem = chemistryFactors[chemistryTier] || chemistryFactors.LFP_CONTAINER_4MWH;

  const exceeds600KwhThreshold = unitEnergyKwh > 600;
  const largeScaleFireTestRequired = exceeds600KwhThreshold;
  const minContainerSeparationFt = ul9540aLargeScaleTested ? 3 : 10;
  const minExposureDistanceFt =
    installationType === 'OUTDOOR_NEAR_EXPOSURE'
      ? ul9540aLargeScaleTested
        ? 10
        : 20
      : installationType === 'INDOOR_DEDICATED'
        ? ul9540aLargeScaleTested
          ? 3
          : 10
        : ul9540aLargeScaleTested
          ? 3
          : 10;
  const indoorMultiplier = installationType === 'INDOOR_DEDICATED' ? 1.25 : 1.0;
  const requiredExhaustCfm = Math.ceil(containerVolumeCuFt * chem.minCfmPerCuFt * chem.offGasMultiplier * indoorMultiplier);
  const recommendedVentAreaSqFt = Number((Math.pow(containerVolumeCuFt, 2 / 3) * chem.ventFactor * indoorMultiplier).toFixed(2));
  // NFPA 855 exposure cooling guidance: baseline 250 gpm + 50 gpm per 4MWh block up to 1,500 gpm for 2 hours
  const recommendedWaterFlowGpm = Math.min(
    1500,
    Math.max(250, Math.ceil((250 + ((unitEnergyKwh * unitCount) / 8000) * 50) * indoorMultiplier))
  );
  const twoHourWaterReserveGallons = recommendedWaterFlowGpm * 120;

  // IEEE 1547-2018 Category III (60 Hz) / EN 50549 & IEC 62933 (50 Hz) ride-through envelope
  const freqBand =
    nominalFrequencyHz === 50
      ? { min: 47.5, max: 51.5, contMin: 49.0, contMax: 51.0, standard: 'EN 50549-2 / IEC 62933 (50 Hz)' }
      : { min: 58.5, max: 61.2, contMin: 58.8, contMax: 61.2, standard: 'IEEE 1547-2018 Cat III (60 Hz)' };
  const ieee1547VoltagePass = voltagePu >= 0.5 && voltagePu <= 1.1;
  const ieee1547FreqPass = frequencyHz >= freqBand.min && frequencyHz <= freqBand.max;
  const rideThroughZone =
    voltagePu >= 0.88 && voltagePu <= 1.1 && frequencyHz >= freqBand.contMin && frequencyHz <= freqBand.contMax
      ? 'CONTINUOUS_OPERATION'
      : ieee1547VoltagePass && ieee1547FreqPass
        ? 'MANDATORY_RIDE_THROUGH'
        : 'MUST_TRIP';

  const findings = [];
  if (largeScaleFireTestRequired && !ul9540aLargeScaleTested) {
    findings.push('NFPA855_MAX_ENERGY_EXCEEDED: Unit >600 kWh requires UL 9540A large-scale fire test & AHJ HMA approval');
  }
  if (proposedSeparationFt < minContainerSeparationFt) {
    findings.push(`SEPARATION_BELOW_MINIMUM: Proposed ${proposedSeparationFt}ft < ${minContainerSeparationFt}ft required`);
  }
  if (exposureDistanceFt < minExposureDistanceFt) {
    findings.push(`EXPOSURE_DISTANCE_BELOW_MINIMUM: Exposure distance ${exposureDistanceFt}ft < ${minExposureDistanceFt}ft required`);
  }
  if (!ieee1547VoltagePass) {
    findings.push(`IEEE1547_CAT3_VOLTAGE_OUT_OF_ENVELOPE: ${voltagePu} pu outside 0.50–1.10 pu Category III mandatory ride-through band`);
  }
  if (!ieee1547FreqPass) {
    findings.push(
      `IEEE1547_CAT3_FREQ_OUT_OF_ENVELOPE: ${frequencyHz} Hz outside ${freqBand.min}–${freqBand.max} Hz (${freqBand.standard}) band`
    );
  }

  return {
    chemistryTier,
    installationType,
    offGasHazardProfile: chem.lflGas,
    totalSiteEnergyMwh: Number(((unitEnergyKwh * unitCount) / 1000).toFixed(2)),
    exceeds600KwhThreshold,
    largeScaleFireTestRequired,
    ul9540aLargeScaleTested,
    minContainerSeparationFt,
    minExposureDistanceFt,
    maxOffGasTripLflPct: 25,
    recommendedAlarmLflPct: 10,
    requiredExhaustCfm,
    recommendedVentAreaSqFt,
    recommendedWaterFlowGpm,
    twoHourWaterReserveGallons,
    ieee1547CategoryIII: {
      nominalFrequencyHz,
      standard: freqBand.standard,
      voltagePu,
      frequencyHz,
      rideThroughZone,
      voltagePass: ieee1547VoltagePass,
      frequencyPass: ieee1547FreqPass,
      compliant: ieee1547VoltagePass && ieee1547FreqPass,
    },
    compliant: findings.length === 0,
    findings,
  };
}

module.exports = {
  BESS_DOMAINS,
  BESS_REGIONS,
  CHEMISTRY_TIERS,
  ALLOWED_INVERTER_PROTOCOLS,
  MANDATORY_CONTROLS,
  NON_WAIVABLE_CODES,
  validateUl9540aReportId,
  validateInterconnectionId,
  validateAhjPermitId,
  evaluateBessUnitCompliance,
  evaluateCommissioningAuditCompliance,
  evaluateFirmwareOrInterlockCompliance,
  evaluateBessIncidentDeadlines,
  computeBessExposure,
  formatCentsUsd,
  parseNonNegativeBigIntString,
  calculateNfpa855EngineeringProfile,
};
