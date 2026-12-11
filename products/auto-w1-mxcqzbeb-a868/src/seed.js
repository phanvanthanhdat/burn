import {
  generateEicCode,
  classifyFacilityScope,
  evaluateSafetyGate,
  evaluateRfnboBatch,
} from './h2sec-engine.js';
import { initializeControlsForFacility, updateControlAssessment } from './compliance-engine.js';
import { storeVaultEvidence } from './vault-engine.js';
import { appendAuditEntry, generateId, signCertificate } from './security.js';

/**
 * Deterministic Seed Data for H2SecForge Operator Studio Demo.
 * Seeds 2 realistic facilities:
 *  1) NordHydro 100 MW PEM Green Hydrogen Gigaplant (EU NIS2 Essential + Seveso III Upper-Tier)
 *  2) GulfCoast H70 Heavy-Duty Refueling Corridor Station (US DOE H2Hub + OSHA PSM + SAE J2601)
 */
export function seedDemoData(store) {
  const state = store.getState();
  if (state.facilities.length > 0) return;

  const activeKey = store.getActiveSigningKey();

  // Facility 1: EU 100 MW PEM Electrolyzer Gigaplant
  const eic1 = generateEicCode('21W000000H2NORD');
  const fac1 = {
    id: 'fac_nordhydro_01',
    name: 'NordHydro 100 MW PEM Gigaplant',
    jurisdiction: 'EU',
    facilityType: 'ELECTROLYZER_PLANT',
    eicCode: eic1,
    hrsStationId: null,
    usFacilityId: null,
    electrolyzerAssetId: 'ELZ-PEM-NS01-0001',
    electrolyzerCapacityMw: 100,
    onSiteStorageKg: 65000, // >= 50t Seveso III Upper-Tier
    dailyOutputKg: 42000,
    employeeCount: 280,
    annualTurnoverEur: 140_000_000,
    rfnboEligible: true,
    ira45vClaimed: false,
    location: 'Hamburg Green Energy Corridor, DE',
    createdAt: new Date().toISOString(),
  };
  fac1.scope = classifyFacilityScope(fac1);
  state.facilities.push(fac1);
  state.controls.push(...initializeControlsForFacility(fac1.id));

  // Pass core safety controls on Facility 1
  for (const cid of ['H2-01', 'H2-02', 'H2-03', 'H2-04', 'H2-05', 'H2-06', 'H2-07', 'H2-08', 'H2-09', 'H2-10', 'H2-11', 'H2-12', 'H2-13', 'H2-14', 'H2-15']) {
    updateControlAssessment(state, fac1.id, cid, {
      status: 'PASS',
      testedBy: 'ing.muller@nordhydro.eu',
      notes: 'Verified during Q4 TÜV/Notified-Body FAT & IEC 62443-3-3 assessment',
    });
  }

  const sc1 = signCertificate('H2SC1', { facilityId: fac1.id, eicCode: fac1.eicCode, scope: fac1.scope }, activeKey);
  store.recordCertificate(sc1);

  const gate1 = evaluateSafetyGate(fac1, {
    h2InO2TripPct: 1.2,
    o2InH2TripPct: 1.2,
    gasCrossoverHardwiredSis: true,
    gasSisSil: 3,
    safetyPlcAirGapped: true,
    keySwitchLockedRun: true,
    controlPlaneAuthenticated: true,
    rogueCellularModemPresent: false,
    atexZone: 'ZONE_1',
    atexCertificateId: 'IECEx PTB 24.0018X',
    atexGasGroup: 'IIC',
    atexTempClass: 'T1',
    h2LeakTripPct: 1.0,
    ventilationInterlocked: true,
    hasHighPressureDispensing: false,
    isElectrolyzer: true,
    stackDpInterlock: true,
    autoN2PurgeVerified: true,
    rectifierEmergencyDcDisconnect: true,
    remoteBypassDisabled: true,
    opticalFlameDetectorPresent: true,
    evaluatedBy: 'ing.muller@nordhydro.eu',
  });
  const sg1 = signCertificate('H2SG1', { gateId: gate1.id, facilityId: fac1.id, decision: gate1.decision, hardBlockCount: gate1.hardBlockCount }, activeKey);
  gate1.certificateToken = sg1.token;
  state.safetyGates.push(gate1);
  store.recordCertificate(sg1);

  const batch1 = evaluateRfnboBatch(fac1, {
    biddingZone: 'DE-LU',
    hydrogenKg: 1750,
    electricityKwh: 91000, // 52.0 kWh/kg
    renewableSharePct: 100,
    gridEmissionFactorGPerKwh: 0,
    embodiedGPerKg: 210,
    hourlyCorrelationVerified: true,
    biddingZoneMatched: true,
    meterCalibrationValid: true,
    meterSignatureVerified: true,
  });
  const rf1 = signCertificate('H2RF1', { batchId: batch1.batchId, facilityId: fac1.id, rfnboQualified: batch1.rfnboQualified, commitmentHash: batch1.commitmentHash }, activeKey);
  batch1.certificateToken = rf1.token;
  state.rfnboBatches.push(batch1);
  store.recordCertificate(rf1);

  // Facility 2: US + EU Hybrid H70 Heavy-Duty Refueling Hub
  const fac2 = {
    id: 'fac_gulfh70_02',
    name: 'GulfCoast H70 Freight Refueling & 25 MW Electrolyzer Hub',
    jurisdiction: 'EU_US_DUAL',
    facilityType: 'HYBRID_ELECTROLYZER_HRS',
    eicCode: generateEicCode('21Z000000H2GULF'),
    hrsStationId: 'DE*H2M*H00412',
    usFacilityId: 'H2H-US-TX-00412',
    electrolyzerAssetId: 'ELZ-ALK-GC02-0008',
    electrolyzerCapacityMw: 25,
    onSiteStorageKg: 8200, // Triggers OSHA PSM (>=4,536 kg) & Seveso Lower-Tier (>=5t)
    dailyOutputKg: 9600,
    employeeCount: 95,
    annualTurnoverEur: 32_000_000,
    rfnboEligible: true,
    ira45vClaimed: true,
    location: 'Houston Ship Channel, TX',
    createdAt: new Date().toISOString(),
  };
  fac2.scope = classifyFacilityScope(fac2);
  state.facilities.push(fac2);
  state.controls.push(...initializeControlsForFacility(fac2.id));

  for (const cid of ['H2-01', 'H2-02', 'H2-03', 'H2-04', 'H2-05', 'H2-06', 'H2-09', 'H2-15']) {
    updateControlAssessment(state, fac2.id, cid, {
      status: 'PASS',
      testedBy: 'safety.lead@gulfh2.us',
      notes: 'Commissioning safety-PLC & SAE J2601 H70-HD verification complete',
    });
  }

  const batch2 = evaluateRfnboBatch(fac2, {
    biddingZone: 'ERCOT-SOUTH',
    hydrogenKg: 1200,
    electricityKwh: 63600, // 53.0 kWh/kg
    renewableSharePct: 99.5,
    gridEmissionFactorGPerKwh: 320,
    embodiedGPerKg: 260,
    hourlyCorrelationVerified: true,
    biddingZoneMatched: true,
    meterCalibrationValid: true,
    meterSignatureVerified: true,
  });
  const rf2 = signCertificate('H2RF1', { batchId: batch2.batchId, facilityId: fac2.id, ira45vTier: batch2.ira45vTier, commitmentHash: batch2.commitmentHash }, activeKey);
  batch2.certificateToken = rf2.token;
  state.rfnboBatches.push(batch2);
  store.recordCertificate(rf2);

  // Seed 10-year AES-256-GCM ATEX Technical File Evidence
  storeVaultEvidence(state, {
    facilityId: fac1.id,
    category: 'atex-iic-certificate',
    filename: 'nordhydro-iecex-ptb-24-0018x-sil3-fat.json',
    content: {
      certificate: 'IECEx PTB 24.0018X',
      gasGroup: 'IIC',
      tempClass: 'T1',
      sisArchitecture: '1oo2D Hard-Wired SIL-3 Safety PLC',
      esdResponseMs: 185,
      verifiedBy: 'TÜV Nord Notified Body 0044',
    },
    retentionDays: 3652,
    legalHold: true,
    uploadedBy: 'ing.muller@nordhydro.eu',
    notes: 'Mandatory 10-year ATEX Annex III Technical File & SIL-3 FAT record',
  });

  // Seed OEM Vendor Attestation
  const vendor = {
    id: generateId('vnd'),
    facilityId: fac1.id,
    vendorName: 'Nel / Siemens Energy Electrolyzer OEM Consortium',
    equipmentType: 'PEM_ELECTROLYZER_STACK_AND_RECTIFIER',
    iec62443Certified: true,
    sbomDelivered: true,
    atexGroupIicCertified: true,
    remoteBackdoorFreeAttested: true,
    attestedAt: new Date().toISOString(),
  };
  const vn1 = signCertificate('H2VN1', { vendorId: vendor.id, facilityId: fac1.id, vendorName: vendor.vendorName }, activeKey);
  vendor.certificateToken = vn1.token;
  state.vendors.push(vendor);
  store.recordCertificate(vn1);

  appendAuditEntry(state.auditChain, {
    actor: 'system-bootstrap',
    role: 'admin',
    action: 'FACTORY_DEMO_SEEDED',
    resourceType: 'system',
    summary: 'Seeded NordHydro 100 MW PEM Gigaplant & GulfCoast H70 Freight Refueling Hub',
  });

  store.save();
}
