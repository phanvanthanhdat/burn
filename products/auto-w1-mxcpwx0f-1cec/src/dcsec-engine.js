'use strict';

const EED_ALPHABET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';

const VALID_TIERS = new Set(['TIER-I', 'TIER-II', 'TIER-III', 'TIER-IV']);
const VALID_EN50600_CLASSES = new Set(['CLASS-1', 'CLASS-2', 'CLASS-3', 'CLASS-4']);
const VALID_SUBSYSTEM_TYPES = new Set([
  'BMS_CHILLER',
  'LIQUID_COOLING_CDU',
  'EPMS_SWITCHGEAR',
  'UPS_STS_PDU',
  'GENERATOR_ATS',
  'FIRE_SUPPRESSION_VESDA',
  'EPO_SAFETY_INTERLOCK',
  'PHYSICAL_ACCESS_DCIM',
]);
const VALID_PROTOCOLS = new Set([
  'BACNET_SC_TLS13',
  'BACNET_IP_UDP_47808',
  'MODBUS_TLS_802',
  'MODBUS_TCP_502',
  'OPCUA_SIGN_ENCRYPT',
  'SNMPV3_AUTHPRIV',
  'SNMPV2C_CLEAR',
  'HARDWIRED_DRY_CONTACT',
]);
const LEGACY_INSECURE_PROTOCOLS = new Set([
  'BACNET_IP_UDP_47808',
  'MODBUS_TCP_502',
  'SNMPV2C_CLEAR',
]);
const ALLOWED_FIRMWARE_ALGS = new Set(['ED25519', 'RSA-PSS-SHA256', 'ECDSA-P384']);
const VALID_POWER_FEEDS = new Set(['FEED_A', 'FEED_B', 'FEED_AB_CONCURRENT', 'SHARED_COMMON']);

function computeEedCheckChar(baseBody) {
  const normalized = String(baseBody || '').toUpperCase().replace(/[^0-9A-Z]/g, '');
  let weightedSum = 0;
  for (let i = 0; i < normalized.length; i += 1) {
    const val = EED_ALPHABET.indexOf(normalized[i]);
    if (val < 0) return null;
    const weight = 36 - (i % 35);
    weightedSum += val * weight;
  }
  const remainder = weightedSum % 36;
  const checkIdx = (36 - remainder) % 36;
  return EED_ALPHABET[checkIdx];
}

function buildValidEedFacilityId(countryCode, year, serial6) {
  const cc = String(countryCode || 'DE').toUpperCase().slice(0, 2);
  const yr = String(year || 2026).slice(0, 4);
  const ser = String(serial6 || '000001').padStart(6, '0').slice(-6);
  const body = `EED-${cc}-${yr}-${ser}`;
  const check = computeEedCheckChar(body);
  return `${body}-${check}`;
}

function validateEuEedFacilityId(rawId) {
  const id = String(rawId || '').trim().toUpperCase();
  const match = /^EED-([A-Z]{2})-(20\d{2})-(\d{6})-([0-9A-Z])$/.exec(id);
  if (!match) {
    return {
      valid: false,
      normalized: id,
      reason: 'Format must match EED-<CC>-<YYYY>-<NNNNNN>-<CHECK> (EU 2024/1364 EED Registry ID)',
    };
  }
  const [, countryCode, yearStr, serial, checkChar] = match;
  const baseBody = `EED-${countryCode}-${yearStr}-${serial}`;
  const expectedCheck = computeEedCheckChar(baseBody);
  if (checkChar !== expectedCheck) {
    return {
      valid: false,
      normalized: id,
      expectedCheck,
      reason: `Weighted Mod-36 check character mismatch (expected "${expectedCheck}", got "${checkChar}")`,
    };
  }
  return {
    valid: true,
    normalized: id,
    countryCode,
    registrationYear: Number(yearStr),
    serial,
    checkChar,
  };
}

function validatePeeringDbFacilityId(rawId) {
  const id = String(rawId || '').trim().toUpperCase();
  const match = /^PDB-FAC-([1-9]\d{0,5})$/.exec(id);
  if (!match) {
    return {
      valid: false,
      normalized: id,
      reason: 'PeeringDB Facility ID must match PDB-FAC-<1..999999>',
    };
  }
  return { valid: true, normalized: id, numericId: Number(match[1]) };
}

function validateBacnetDeviceInstance(instance) {
  const num = Number(instance);
  if (!Number.isInteger(num) || num < 0 || num > 4194302) {
    return {
      valid: false,
      reason: 'ASHRAE 135 BACnet Device Instance must be an integer in 0..4194302 (4194303 is unconfigured/broadcast)',
    };
  }
  return { valid: true, instance: num, hex: `0x${num.toString(16).toUpperCase().padStart(6, '0')}` };
}

function validateZoneControllerId(rawId) {
  const id = String(rawId || '').trim().toUpperCase();
  const ok = /^(HALL-\d{2}-ROW-[A-Z]{1,2}-(CDU|BMS|PDU)-\d{3}|SUB-\d{2}-(ATS|SWG|EPO)-\d{3}|UPS-[AB]-\d{3})$/.test(id);
  if (!ok) {
    return {
      valid: false,
      normalized: id,
      reason: 'Controller ID must match HALL-NN-ROW-A-(CDU|BMS|PDU)-NNN, SUB-NN-(ATS|SWG|EPO)-NNN, or UPS-(A|B)-NNN',
    };
  }
  return { valid: true, normalized: id };
}

function validateTierAndEn50600(tier, en50600Class) {
  const normTier = String(tier || '').trim().toUpperCase();
  const normClass = String(en50600Class || '').trim().toUpperCase();
  const errors = [];
  if (!VALID_TIERS.has(normTier)) errors.push(`Invalid Uptime/TIA-942 Tier "${tier}" (expected TIER-I..TIER-IV)`);
  if (!VALID_EN50600_CLASSES.has(normClass)) errors.push(`Invalid EN 50600 Availability Class "${en50600Class}" (expected CLASS-1..CLASS-4)`);
  return { valid: errors.length === 0, tier: normTier, en50600Class: normClass, errors };
}

function classifyNis2AndEedScope(facility) {
  const itPowerKw = Math.max(0, Math.floor(Number(facility.installedItPowerKw || 0)));
  const staffCount = Math.max(0, Math.floor(Number(facility.staffCount || 0)));
  const turnoverEurCents = BigInt(facility.annualTurnoverEurCents || '0');
  const countryCode = String(facility.countryCode || 'DE').toUpperCase();
  const commissioningYear = Number(facility.commissioningYear || 2024);
  const isCloudOrIxSystemic = Boolean(facility.isCloudOrIxSystemic);

  // EU NIS2 Directive (EU) 2022/2555 Annex I Sector 8 (Digital Infrastructure — Data Centre Service Providers)
  // Large (>=250 staff or >€50M turnover) or systemic AI/cloud/IX hub => Essential Entity
  // Medium (>=50 staff or >€10M turnover) => Important Entity
  const FIFTY_MILLION_CENTS = 5_000_000_000n;
  const TEN_MILLION_CENTS = 1_000_000_000n;

  let nis2EntityType = 'MONITORED_OPERATOR';
  if (isCloudOrIxSystemic || staffCount >= 250 || turnoverEurCents > FIFTY_MILLION_CENTS || itPowerKw >= 10000) {
    nis2EntityType = 'ESSENTIAL_ENTITY';
  } else if (staffCount >= 50 || turnoverEurCents > TEN_MILLION_CENTS || itPowerKw >= 500) {
    nis2EntityType = 'IMPORTANT_ENTITY';
  }

  // EU EED Delegated Regulation (EU) 2024/1364: Mandatory annual reporting for >= 500 kW installed IT power demand
  const eedReportingMandatory = itPowerKw >= 500;

  // Germany EnEfG §11 PUE ceiling (scaled x1000): new facilities from July 2026 <= 1.200; existing <= 1.300 (target) / 1.500 (interim)
  let enefgPueTargetMilli = 1300;
  if (countryCode === 'DE') {
    enefgPueTargetMilli = commissioningYear >= 2026 ? 1200 : 1300;
  } else {
    enefgPueTargetMilli = commissioningYear >= 2026 ? 1250 : 1350;
  }

  return {
    nis2Sector: 'ANNEX_I_SECTOR_8_DIGITAL_INFRASTRUCTURE_DATA_CENTRE',
    nis2EntityType,
    eedReportingMandatory,
    eedThresholdKw: 500,
    installedItPowerKw: itPowerKw,
    enefgPueTargetMilli,
    enefgPueTargetFormatted: (enefgPueTargetMilli / 1000).toFixed(3),
    liquidCoolingMandateAdvisory: itPowerKw >= 15000 || Number(facility.maxRackDensityKw || 0) >= 40,
  };
}

function computeEedSustainabilityMetrics(input, facility = {}) {
  const totalKwh = BigInt(Math.max(1, Math.round(Number(input.totalFacilityEnergyKwh || 1))));
  const itKwh = BigInt(Math.max(1, Math.round(Number(input.itEquipmentEnergyKwh || 1))));
  const waterLiters = BigInt(Math.max(0, Math.round(Number(input.waterConsumptionLiters || 0))));
  const renewableKwh = BigInt(Math.max(0, Math.round(Number(input.renewableEnergyKwh || 0))));
  const reusedHeatKwh = BigInt(Math.max(0, Math.round(Number(input.reusedWasteHeatKwh || 0))));
  const itPowerKw = Math.max(0, Math.floor(Number(input.installedItPowerKw ?? facility.installedItPowerKw ?? 0)));

  if (totalKwh < itKwh) {
    const err = new Error('Total facility energy (kWh) cannot be less than IT equipment energy (kWh) — PUE must be >= 1.000');
    err.status = 400;
    err.code = 'INVALID_PUE_PHYSICS';
    throw err;
  }

  const scope = classifyNis2AndEedScope({ ...facility, installedItPowerKw: itPowerKw });

  // Exact integer scaling: PUE in milli-units (1250 = 1.250), WUE in mL/kWh, REF & ERF in basis points (0..10000)
  const pueMilliBig = (totalKwh * 1000n) / itKwh;
  const pueMilli = Number(pueMilliBig);
  const wueMlPerKwhBig = (waterLiters * 1000n) / itKwh;
  const wueMlPerKwh = Number(wueMlPerKwhBig);
  const boundedRenewable = renewableKwh > totalKwh ? totalKwh : renewableKwh;
  const refBps = Number((boundedRenewable * 10000n) / totalKwh);
  const wasteHeatPool = totalKwh;
  const boundedReused = reusedHeatKwh > wasteHeatPool ? wasteHeatPool : reusedHeatKwh;
  const erfBps = Number((boundedReused * 10000n) / wasteHeatPool);

  const enefgPueCompliant = pueMilli <= scope.enefgPueTargetMilli;
  // Germany EnEfG §11 ERF minimum 10% (1000 bps) for new facilities 2026+
  const enefgErfTargetBps = (facility.countryCode === 'DE' && Number(facility.commissioningYear || 2024) >= 2026) ? 1000 : 0;
  const enefgErfCompliant = erfBps >= enefgErfTargetBps;

  let eedStatus = 'COMPLIANT';
  if (!scope.eedReportingMandatory) {
    eedStatus = 'EXEMPT_BELOW_500KW';
  } else if (!enefgPueCompliant) {
    eedStatus = 'PUE_EXCEEDANCE';
  } else if (!enefgErfCompliant) {
    eedStatus = 'ERF_BELOW_MANDATE';
  }

  // Exact BigInt potential administrative fine exposure under EnEfG §19 / EU EED national transposition
  let statutoryNonComplianceExposureEurCents = 0n;
  if (scope.eedReportingMandatory && (!enefgPueCompliant || !enefgErfCompliant)) {
    statutoryNonComplianceExposureEurCents = 10_000_000n; // €100,000.00
  }

  return {
    reportingPeriod: String(input.reportingPeriod || '2026-ANNUAL'),
    installedItPowerKw: itPowerKw,
    eedReportingMandatory: scope.eedReportingMandatory,
    totalFacilityEnergyKwh: totalKwh.toString(),
    itEquipmentEnergyKwh: itKwh.toString(),
    waterConsumptionLiters: waterLiters.toString(),
    renewableEnergyKwh: boundedRenewable.toString(),
    reusedWasteHeatKwh: boundedReused.toString(),
    pueMilli,
    pueFormatted: (pueMilli / 1000).toFixed(3),
    pueTargetMilli: scope.enefgPueTargetMilli,
    pueTargetFormatted: scope.enefgPueTargetFormatted,
    enefgPueCompliant,
    wueMlPerKwh,
    wueLitersPerKwhFormatted: (wueMlPerKwh / 1000).toFixed(3),
    refBps,
    refPercentFormatted: (refBps / 100).toFixed(2),
    erfBps,
    erfPercentFormatted: (erfBps / 100).toFixed(2),
    enefgErfTargetBps,
    enefgErfCompliant,
    eedStatus,
    statutoryNonComplianceExposureEurCents: statutoryNonComplianceExposureEurCents.toString(),
  };
}

function evaluateOtSubsystemGate(node, facility = {}) {
  const hardBlocks = [];
  const warnings = [];
  const protocol = String(node.protocol || 'BACNET_SC_TLS13').toUpperCase();
  const type = String(node.subsystemType || 'BMS_CHILLER').toUpperCase();

  if (!VALID_SUBSYSTEM_TYPES.has(type)) {
    hardBlocks.push({
      code: 'HB-DC-00',
      severity: 'CRITICAL',
      title: 'Unrecognized OT Subsystem Type',
      detail: `Subsystem type "${type}" is outside EN 50600 / IEC 62443 data center taxonomy`,
    });
  }

  if (!VALID_PROTOCOLS.has(protocol)) {
    hardBlocks.push({
      code: 'HB-DC-01',
      severity: 'CRITICAL',
      title: 'Unapproved Industrial Protocol',
      detail: `Protocol "${protocol}" is not permitted on facility OT zones`,
    });
  }

  // HB-DC-01: Unencrypted legacy BACnet/IP, Modbus/TCP or SNMPv2c exposed to Corporate IT / Tenant network without DMZ proxy
  if (
    LEGACY_INSECURE_PROTOCOLS.has(protocol) &&
    (Boolean(node.routableFromCorpIt) || Boolean(node.routableFromTenantNetwork) || !Boolean(node.iec62443DmzProxyEnforced))
  ) {
    hardBlocks.push({
      code: 'HB-DC-01',
      severity: 'CRITICAL',
      title: 'Unencrypted Legacy BMS/EPMS Protocol Exposed Without IEC 62443 DMZ Proxy',
      detail: `Protocol ${protocol} requires BACnet/SC (TLS 1.3) or Modbus/TLS upgrade, or strict IEC 62443-3-3 DMZ protocol proxy with zero Corporate IT/Tenant routability`,
    });
  }

  // HB-DC-02: EPO, Generator ATS or VESDA/Fire Suppression relay remotely writable over IP
  const isSafetyInterlockSystem = type === 'EPO_SAFETY_INTERLOCK' || type === 'GENERATOR_ATS' || type === 'FIRE_SUPPRESSION_VESDA';
  if (isSafetyInterlockSystem && (Boolean(node.remoteIpActuationEnabled) || !Boolean(node.physicalKeySwitchAirGap))) {
    hardBlocks.push({
      code: 'HB-DC-02',
      severity: 'CRITICAL',
      title: 'Life-Safety / EPO / Generator ATS / Fire Suppression Remote IP Exposure',
      detail: `${type} actuation must be hardwired/physical key-switch air-gapped with remote IP actuation disabled (EN 50600-2-2 / NFPA 75 / IEC 62443 SL-3)`,
    });
  }

  // HB-DC-03: Liquid-Cooling CDU / Chiller thermal watchdog missing OR persistent vendor cellular modem / non-JIT jumpbox
  const isCoolingSystem = type === 'LIQUID_COOLING_CDU' || type === 'BMS_CHILLER';
  if (isCoolingSystem && !Boolean(node.hardwareThermalWatchdog)) {
    hardBlocks.push({
      code: 'HB-DC-03',
      severity: 'CRITICAL',
      title: 'Liquid-Cooling CDU / Chiller Out-of-Band Hardware Thermal & Leak Watchdog Missing',
      detail: 'Direct-to-chip liquid cooling CDUs and chillers require an independent hardware thermal/manifold-pressure trip watchdog to prevent AI GPU rack thermal runaway',
    });
  }
  if (Boolean(node.vendorCellularModemActive) || (Boolean(node.vendorRemoteAccessEnabled) && !Boolean(node.dualControlJitEnforced))) {
    hardBlocks.push({
      code: 'HB-DC-03',
      severity: 'CRITICAL',
      title: 'Unauthorized Vendor Cellular Modem or Persistent Non-JIT Remote Access',
      detail: 'Vendor MEP/CDU/BMS maintenance requires disabled cellular modems and time-bounded dual-control JIT jump sessions',
    });
  }

  // HB-DC-04: Tenant-to-OT VRF/VLAN & 802.1X Segmentation Breach
  if (!Boolean(node.tenantVrfIsolated) || Boolean(node.sharedIpmiBmcBackbone)) {
    hardBlocks.push({
      code: 'HB-DC-04',
      severity: 'CRITICAL',
      title: 'Tenant-to-OT Network Segmentation Failure (VRF / IPMI Isolation Breach)',
      detail: 'Colocation customer cages and IPMI/BMC management VLANs must be cryptographically/VRF isolated from facility BMS/EPMS OT backbones',
    });
  }

  // HB-DC-05: Unpatched CISA KEV > 15 days without compensating air-gap OR default credentials present
  const kevAgeDays = Number(node.unpatchedKevAgeDays || 0);
  if (Boolean(node.defaultCredentialsPresent) || (kevAgeDays > 15 && !Boolean(node.compensatingVirtualPatchOrAirGap))) {
    hardBlocks.push({
      code: 'HB-DC-05',
      severity: 'CRITICAL',
      title: 'Default Controller Credentials or Overdue CISA KEV (>15 Days)',
      detail: Boolean(node.defaultCredentialsPresent)
        ? 'Factory default controller credentials detected on OT device'
        : `Unpatched CISA KEV aged ${kevAgeDays} days exceeds 15-day NIS2 critical-infrastructure remediation ceiling without compensating air-gap`,
    });
  }

  if (node.bacnetDeviceInstance != null) {
    const bv = validateBacnetDeviceInstance(node.bacnetDeviceInstance);
    if (!bv.valid) {
      warnings.push({ code: 'WARN-BACNET-INSTANCE', detail: bv.reason });
    }
  }
  if (protocol === 'BACNET_IP_UDP_47808' && Boolean(node.iec62443DmzProxyEnforced) && !node.routableFromCorpIt && !node.routableFromTenantNetwork) {
    warnings.push({
      code: 'WARN-MIGRATE-BACNET-SC',
      detail: 'Legacy BACnet/IP is contained by DMZ proxy; schedule migration to ASHRAE 135 BACnet/SC (TLS 1.3)',
    });
  }

  const securityLevelAchieved = hardBlocks.length > 0
    ? 'SL-0'
    : protocol === 'BACNET_SC_TLS13' || protocol === 'MODBUS_TLS_802' || protocol === 'OPCUA_SIGN_ENCRYPT' || protocol === 'HARDWIRED_DRY_CONTACT'
      ? (Boolean(node.physicalKeySwitchAirGap) ? 'SL-4' : 'SL-3')
      : 'SL-2';

  return {
    gateDecision: hardBlocks.length === 0 ? 'PASS' : 'BLOCKED',
    hardBlockCount: hardBlocks.length,
    hardBlocks,
    warnings,
    securityLevelAchieved,
    iec62443Zone: node.iec62443Zone || (isSafetyInterlockSystem ? 'ZONE_0_SAFETY_AIRGAP' : 'ZONE_1_OT_CRITICAL'),
    facilityId: facility.id || node.facilityId || null,
    evaluatedAt: new Date().toISOString(),
  };
}

function evaluateFirmwareChangeGate(release, facility = {}, state = {}) {
  const hardBlocks = [];
  const warnings = [];
  const alg = String(release.signatureAlg || '').toUpperCase();
  const powerFeed = String(release.targetPowerFeed || 'FEED_A').toUpperCase();
  const canaryPercent = Number(release.canaryBlastRadiusPercent ?? 100);
  const ambientTempC = Number(release.ambientTempC ?? 25);
  const coolingHeadroomPercent = Number(release.coolingHeadroomPercent ?? 25);
  const emergencyFreeze = Boolean(state && state.governance && state.governance.emergencyChangeFreeze && state.governance.emergencyChangeFreeze.active);

  if (emergencyFreeze) {
    hardBlocks.push({
      code: 'EMERGENCY_CHANGE_FREEZE_ACTIVE',
      severity: 'CRITICAL',
      title: 'Global Emergency OT Change Freeze Kill-Switch Active',
      detail: `Change freeze active: ${state.governance.emergencyChangeFreeze.reason || 'Grid/Thermal Emergency'}`,
    });
  }

  if (!ALLOWED_FIRMWARE_ALGS.has(alg) || !release.sha256Digest || !/^[0-9a-f]{64}$/i.test(String(release.sha256Digest))) {
    hardBlocks.push({
      code: 'UNSIGNED_OR_WEAK_FIRMWARE',
      severity: 'CRITICAL',
      title: 'Missing Cryptographic Signature or Valid SHA-256 Digest',
      detail: 'Controller firmware requires ED25519, RSA-PSS-SHA256, or ECDSA-P384 signature with 64-char SHA-256 digest',
    });
  }

  if (!Boolean(release.sbomAttested) || !['CYCLONEDX', 'SPDX'].includes(String(release.sbomFormat || '').toUpperCase())) {
    hardBlocks.push({
      code: 'SBOM_MISSING',
      severity: 'CRITICAL',
      title: 'CycloneDX / SPDX Firmware SBOM Required',
      detail: 'EU CRA / NIS2 supply-chain verification requires signed CycloneDX or SPDX SBOM prior to BMS/UPS/CDU controller flashing',
    });
  }

  if (!Boolean(release.labThermalSoakPassed)) {
    hardBlocks.push({
      code: 'LAB_SOAK_TEST_REQUIRED',
      severity: 'CRITICAL',
      title: 'Digital-Twin / Lab Thermal & Failover Soak Test Incomplete',
      detail: 'Controller firmware must pass lab failover and thermal-loop soak validation before production rack deployment',
    });
  }

  // Concurrent Dual-Feed A+B Maintenance Hard Block (Tier III / IV 2N concurrent maintainability invariant!)
  if (powerFeed === 'FEED_AB_CONCURRENT' || !Boolean(release.nPlusOneRedundancyVerified)) {
    hardBlocks.push({
      code: 'CONCURRENT_AB_FEED_MAINTENANCE_BLOCK',
      severity: 'CRITICAL',
      title: 'Concurrent Dual-Feed A+B Maintenance Prohibited (2N / N+1 Redundancy Invariant)',
      detail: 'Cannot flash Feed A and Feed B UPS/ATS/CDU controllers simultaneously or without verified N+1 redundancy headroom',
    });
  }

  if (!Number.isFinite(canaryPercent) || canaryPercent <= 0 || canaryPercent > 10) {
    hardBlocks.push({
      code: 'CANARY_BLAST_RADIUS_EXCEEDED',
      severity: 'CRITICAL',
      title: 'Canary Blast Radius Exceeds 10% Limit',
      detail: `Requested canary wave ${canaryPercent}% exceeds strict 10% blast-radius guardrail for data center OT controllers`,
    });
  }

  if (ambientTempC > 38 && coolingHeadroomPercent < 15) {
    hardBlocks.push({
      code: 'AMBIENT_THERMAL_ENVELOPE_EXCEEDED',
      severity: 'CRITICAL',
      title: 'Extreme Heatwave Thermal Envelope Block',
      detail: `Ambient temperature ${ambientTempC}°C with only ${coolingHeadroomPercent}% cooling headroom prohibits live BMS/CDU firmware changes`,
    });
  }

  if (!VALID_POWER_FEEDS.has(powerFeed)) {
    warnings.push({ code: 'UNKNOWN_POWER_FEED', detail: `Power feed "${powerFeed}" normalized` });
  }

  return {
    gateDecision: hardBlocks.length === 0 ? 'APPROVED_FOR_CANARY' : 'BLOCKED',
    hardBlockCount: hardBlocks.length,
    hardBlocks,
    warnings,
    canaryBlastRadiusPercent: canaryPercent,
    targetPowerFeed: powerFeed,
    facilityId: facility.id || release.facilityId || null,
    evaluatedAt: new Date().toISOString(),
  };
}

function computeIncidentExposure(incident, facility = {}) {
  const scope = classifyNis2AndEedScope(facility);
  const detectedAtMs = new Date(incident.detectedAt || Date.now()).getTime();
  const nowMs = Date.now();
  const outageMinutes = BigInt(Math.max(0, Math.floor(Number(incident.outageMinutes || 0))));
  const affectedItLoadKw = BigInt(Math.max(0, Math.floor(Number(incident.affectedItLoadKw || 0))));
  const annualTurnoverEurCents = BigInt(facility.annualTurnoverEurCents || '12000000000'); // default €120M
  const contractedMrrEurCents = BigInt(facility.contractedMrrEurCents || '450000000'); // default €4.5M/mo
  const coolingLoss = Boolean(incident.coolingLoss);
  const tier = String(facility.tier || 'TIER-IV').toUpperCase();

  // Statutory & Contractual Reporting Clocks
  const tenantP1Deadline = new Date(detectedAtMs + 1 * 3600 * 1000).toISOString(); // 1h Hyperscale Tenant P1 notice
  const nis2EarlyWarningDeadline = new Date(detectedAtMs + 24 * 3600 * 1000).toISOString(); // 24h EU NIS2 Art. 23(4)(a)
  const nis2AssessmentDeadline = new Date(detectedAtMs + 72 * 3600 * 1000).toISOString(); // 72h EU NIS2 Art. 23(4)(b)
  const nis2FinalReportDeadline = new Date(detectedAtMs + 30 * 86400 * 1000).toISOString(); // 1-month EU NIS2 Art. 23(4)(d)

  // EU NIS2 Art. 34 Statutory Fine Ceiling (exact BigInt EUR cents)
  let nis2MaxFineEurCents = 0n;
  if (scope.nis2EntityType === 'ESSENTIAL_ENTITY') {
    const floor = 1_000_000_000n; // €10,000,000.00
    const pct = (annualTurnoverEurCents * 2n) / 100n;
    nis2MaxFineEurCents = pct > floor ? pct : floor;
  } else if (scope.nis2EntityType === 'IMPORTANT_ENTITY') {
    const floor = 700_000_000n; // €7,000,000.00
    const pct = (annualTurnoverEurCents * 14n) / 1000n;
    nis2MaxFineEurCents = pct > floor ? pct : floor;
  }

  // Tenant Colocation SLA Credit Clawback (exact BigInt EUR cents)
  let slaCreditBps = 0n;
  const thresholdMin = tier === 'TIER-IV' ? 1n : tier === 'TIER-III' ? 5n : 15n;
  if (outageMinutes >= 240n) slaCreditBps = 10000n; // 100% monthly MRR credit
  else if (outageMinutes >= 60n) slaCreditBps = 5000n; // 50% monthly MRR credit
  else if (outageMinutes >= 15n) slaCreditBps = 2500n; // 25% monthly MRR credit
  else if (outageMinutes >= thresholdMin) slaCreditBps = 1000n; // 10% monthly MRR credit
  const tenantSlaCreditEurCents = (contractedMrrEurCents * slaCreditBps) / 10000n;

  // GPU / High-Density AI Rack Downtime & Thermal Damage Reserve (exact BigInt EUR cents)
  // €12/kW-hour equivalent = 20 EUR cents per kW-minute; thermal loss adds 5x hardware/cooling recovery reserve
  const baseDowntimeCents = affectedItLoadKw * outageMinutes * 20n;
  const thermalDamageReserveEurCents = coolingLoss ? baseDowntimeCents * 5n + affectedItLoadKw * 15000n : baseDowntimeCents;

  // EU EED / EnEfG Non-Reporting Administrative Exposure if telemetry corrupted
  const eedTelemetryFineEurCents = Boolean(incident.eedTelemetryCorrupted) ? 10_000_000n : 0n;

  const totalExposureEurCents =
    nis2MaxFineEurCents + tenantSlaCreditEurCents + thermalDamageReserveEurCents + eedTelemetryFineEurCents;

  const earlyWarningOverdue = !incident.nis2EarlyWarningFiledAt && nowMs > new Date(nis2EarlyWarningDeadline).getTime();
  const assessmentOverdue = !incident.nis2AssessmentFiledAt && nowMs > new Date(nis2AssessmentDeadline).getTime();
  const tenantNoticeOverdue = !incident.tenantNotifiedAt && nowMs > new Date(tenantP1Deadline).getTime();

  return {
    nis2EntityType: scope.nis2EntityType,
    clocks: {
      tenantP1Deadline,
      nis2EarlyWarningDeadline,
      nis2AssessmentDeadline,
      nis2FinalReportDeadline,
      tenantNoticeOverdue,
      earlyWarningOverdue,
      assessmentOverdue,
    },
    exposure: {
      currency: 'EUR',
      nis2MaxFineEurCents: nis2MaxFineEurCents.toString(),
      tenantSlaCreditEurCents: tenantSlaCreditEurCents.toString(),
      thermalDamageReserveEurCents: thermalDamageReserveEurCents.toString(),
      eedTelemetryFineEurCents: eedTelemetryFineEurCents.toString(),
      totalExposureEurCents: totalExposureEurCents.toString(),
      totalExposureFormatted: formatEurCents(totalExposureEurCents),
    },
  };
}

function formatEurCents(centsBig) {
  const val = typeof centsBig === 'bigint' ? centsBig : BigInt(centsBig || '0');
  const negative = val < 0n;
  const abs = negative ? -val : val;
  const euros = abs / 100n;
  const cents = abs % 100n;
  const euroStr = euros.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${negative ? '-' : ''}€${euroStr}.${cents.toString().padStart(2, '0')}`;
}

module.exports = {
  VALID_TIERS,
  VALID_EN50600_CLASSES,
  VALID_SUBSYSTEM_TYPES,
  VALID_PROTOCOLS,
  LEGACY_INSECURE_PROTOCOLS,
  ALLOWED_FIRMWARE_ALGS,
  VALID_POWER_FEEDS,
  computeEedCheckChar,
  buildValidEedFacilityId,
  validateEuEedFacilityId,
  validatePeeringDbFacilityId,
  validateBacnetDeviceInstance,
  validateZoneControllerId,
  validateTierAndEn50600,
  classifyNis2AndEedScope,
  computeEedSustainabilityMetrics,
  evaluateOtSubsystemGate,
  evaluateFirmwareChangeGate,
  computeIncidentExposure,
  formatEurCents,
};
