'use strict';

const { ensureSigningKeys, hashPin, appendAudit } = require('./security');
const { ensureVaultState, storeVaultDocument } = require('./vault-engine');
const {
  registerPartner,
  registerBattery,
  submitCarbonDeclaration,
  certifyCarbonDeclaration,
  submitRecycledDeclaration,
  certifyRecycledDeclaration,
  submitRecyclingReport,
  compileDigitalPassport,
  certifyDigitalPassport,
} = require('./passport-engine');

function createInitialState() {
  const systemActor = { id: 'sys_seed', name: 'BatteryForge Bootstrap', email: 'system@batteryforge.local', role: 'ADMIN' };
  const directorActor = { id: 'usr_dir', name: 'Dr. Katrin Brandt', email: 'katrin.brandt@voltaic.eu', role: 'COMPLIANCE_DIRECTOR' };
  const engineerActor = { id: 'usr_eng', name: 'Jonas Lindner', email: 'jonas.lindner@voltaic.eu', role: 'BATTERY_ENGINEER' };
  const lcaActor = { id: 'usr_lca', name: 'Sofia Rossi', email: 'sofia.rossi@voltaic.eu', role: 'LCA_ANALYST' };

  const state = {
    meta: {
      product: 'BatteryForge',
      version: '1.0.0',
      regulation: 'EU 2023/1542 (EU Battery Regulation)',
      passportDeadline: '2027-02-18',
      createdAt: new Date().toISOString(),
    },
    apiKeys: {
      bp_admin_key: {
        id: 'usr_admin',
        name: 'System Admin',
        email: 'admin@voltaic.eu',
        role: 'ADMIN',
        regionScope: 'GLOBAL',
      },
      bp_director_key: {
        id: 'usr_dir',
        name: 'Dr. Katrin Brandt',
        email: 'katrin.brandt@voltaic.eu',
        role: 'COMPLIANCE_DIRECTOR',
        regionScope: 'GLOBAL',
      },
      bp_engineer_key: {
        id: 'usr_eng',
        name: 'Jonas Lindner',
        email: 'jonas.lindner@voltaic.eu',
        role: 'BATTERY_ENGINEER',
        regionScope: 'GLOBAL',
      },
      bp_lca_key: {
        id: 'usr_lca',
        name: 'Sofia Rossi',
        email: 'sofia.rossi@voltaic.eu',
        role: 'LCA_ANALYST',
        regionScope: 'GLOBAL',
      },
      bp_dach_key: {
        id: 'usr_dach',
        name: 'Lukas Meyer',
        email: 'lukas.meyer@voltaic.eu',
        role: 'DACH_PLANT_MGR',
        regionScope: 'DACH',
      },
      bp_auditor_key: {
        id: 'usr_aud',
        name: 'Henrik Holm',
        email: 'henrik.holm@tuv-notified.eu',
        role: 'AUDITOR',
        regionScope: 'GLOBAL',
      },
    },
    partners: [],
    batteries: [],
    carbonDeclarations: [],
    recycledDeclarations: [],
    recyclingReports: [],
    passports: [],
    waivers: [],
    radarSweeps: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    governance: {
      regionFreezes: {},
    },
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensureVaultState(state);

  // 1. Seed Partners (2 Cell Suppliers + 1 Authorized Recycler)
  registerPartner(state, directorActor, {
    id: 'prt_cell_dach',
    name: 'Salzgitter CellWorks GmbH',
    partnerType: 'CELL_SUPPLIER',
    countryCode: 'DE',
    regionCode: 'DACH',
    eoriOrPermit: 'DE7712049182001',
    contactEmail: 'lca@salzgitter-cells.de',
  });

  registerPartner(state, directorActor, {
    id: 'prt_cell_nordic',
    name: 'Skelleftea CleanCell AB',
    partnerType: 'CELL_SUPPLIER',
    countryCode: 'SE',
    regionCode: 'NORDIC',
    eoriOrPermit: 'SE559102837401',
    contactEmail: 'passport@cleancell.se',
  });

  registerPartner(state, directorActor, {
    id: 'prt_rec_benelux',
    name: 'Antwerp Circular Hydromet NV',
    partnerType: 'AUTHORIZED_RECYCLER',
    countryCode: 'BE',
    regionCode: 'BENELUX',
    eoriOrPermit: 'BE-REC-2026-0881',
    contactEmail: 'ops@antwerp-hydromet.be',
  });

  // 2. Seed 4 Batteries (2 PASS out of the box, 2 BLOCKED with realistic EU 2023/1542 scenarios)
  // Battery #1: EV NMC811 82 kWh (DACH) — PASS (Class B 64.0 kgCO2e/kWh, meets 2031 recycled content, BPCF1+BPRC1+BPDP1 certified)
  const batEv = registerBattery(state, engineerActor, {
    id: 'bat_ev_nmc_01',
    ubi: 'BPP-2026-DE-EV-01',
    modelName: 'Voltaic V82-NMC811 EV Pack',
    manufacturerName: 'Voltaic Mobility GmbH',
    manufacturerEori: 'DE8492017462910',
    manufacturingPlant: 'Salzgitter Gigafactory 1, DE',
    manufacturingDate: '2026-03-10',
    reportingYear: 2026,
    regionCode: 'DACH',
    supplierId: 'prt_cell_dach',
    category: 'EV',
    chemistry: 'NMC811',
    ratedCapacityWh: 82000,
    nominalVoltageMv: 400000,
    massGrams: 465000,
    gtin14: '04260991230015',
    serialNumber: 'DE-EV-2026-0001',
    mercuryPpm: 0,
    cadmiumPpm: 0,
    leadPpm: 12,
    notifiedBodyVerified: true,
    notifiedBodyId: 'NB-0123-TUV-SUD',
    smelterChainVerified: true,
    expectedLifetimeCycles: 2000,
    initialSohBps: 9850,
    roundTripEfficiencyBps: 9350,
    internalResistanceMicroOhm: 22000,
    fullCycleCount: 45,
  });

  // 82 kWh * 64.0 kgCO2e/kWh = 5,248,000 gCO2e total
  const cfd1 = submitCarbonDeclaration(state, lcaActor, {
    id: 'cfd_ev_nmc_01',
    batteryId: batEv.id,
    rawMaterialGrams: 3148000,
    manufacturingGrams: 1680000,
    distributionGrams: 180000,
    endOfLifeGrams: 240000,
  });
  certifyCarbonDeclaration(state, directorActor, cfd1.id);

  const rcd1 = submitRecycledDeclaration(state, lcaActor, {
    id: 'rcd_ev_nmc_01',
    batteryId: batEv.id,
    phase: 'PHASE_1_2031',
    cobaltTotalGrams: 9500,
    cobaltRecycledGrams: 1900, // 20.00% >= 16%
    lithiumTotalGrams: 8200,
    lithiumRecycledGrams: 656, // 8.00% >= 6%
    nickelTotalGrams: 54000,
    nickelRecycledGrams: 4860, // 9.00% >= 6%
  });
  certifyRecycledDeclaration(state, directorActor, rcd1.id);

  const bpp1 = compileDigitalPassport(state, engineerActor, { id: 'bpp_ev_nmc_01', batteryId: batEv.id });
  certifyDigitalPassport(state, directorActor, bpp1.id);

  // Battery #2: Industrial BESS LFP 250 kWh (BENELUX) — PASS (Class A 48.0 kgCO2e/kWh, zero Co/Ni, 8% recycled Li)
  const batBess = registerBattery(state, engineerActor, {
    id: 'bat_bess_lfp_02',
    ubi: 'BPP-2026-NL-BESS-02',
    modelName: 'GridCore 250kWh LFP Rack',
    manufacturerName: 'Voltaic Energy Storage BV',
    manufacturerEori: 'NL861204918B01',
    manufacturingPlant: 'Rotterdam Energy Hub, NL',
    manufacturingDate: '2026-04-02',
    reportingYear: 2026,
    regionCode: 'BENELUX',
    supplierId: 'prt_cell_dach',
    category: 'INDUSTRIAL_GT_2KWH',
    chemistry: 'LFP',
    ratedCapacityWh: 250000,
    nominalVoltageMv: 800000,
    massGrams: 1950000,
    gtin14: '04260991230022',
    serialNumber: 'NL-BESS-2026-0002',
    mercuryPpm: 0,
    cadmiumPpm: 0,
    leadPpm: 0,
    notifiedBodyVerified: true,
    notifiedBodyId: 'NB-0344-DEKRA',
    smelterChainVerified: true,
    expectedLifetimeCycles: 6000,
    initialSohBps: 9920,
    roundTripEfficiencyBps: 9100,
    internalResistanceMicroOhm: 15000,
    fullCycleCount: 120,
  });

  // 250 kWh * 48.0 kgCO2e/kWh = 12,000,000 gCO2e total -> Class A
  const cfd2 = submitCarbonDeclaration(state, lcaActor, {
    id: 'cfd_bess_lfp_02',
    batteryId: batBess.id,
    rawMaterialGrams: 6800000,
    manufacturingGrams: 3900000,
    distributionGrams: 600000,
    endOfLifeGrams: 700000,
  });
  certifyCarbonDeclaration(state, directorActor, cfd2.id);

  const rcd2 = submitRecycledDeclaration(state, lcaActor, {
    id: 'rcd_bess_lfp_02',
    batteryId: batBess.id,
    phase: 'PHASE_1_2031',
    cobaltTotalGrams: 0,
    cobaltRecycledGrams: 0,
    lithiumTotalGrams: 22000,
    lithiumRecycledGrams: 1760, // 8.00% >= 6%
    nickelTotalGrams: 0,
    nickelRecycledGrams: 0,
  });
  certifyRecycledDeclaration(state, directorActor, rcd2.id);

  const bpp2 = compileDigitalPassport(state, engineerActor, { id: 'bpp_bess_lfp_02', batteryId: batBess.id });
  certifyDigitalPassport(state, directorActor, bpp2.id);

  // Battery #3: LMT E-Bike Pack 720 Wh (WEU) — BLOCKED: Carbon Footprint 118.0 kgCO2e/kWh > 105 kg ceiling (Non-Waivable!)
  const batLmt = registerBattery(state, engineerActor, {
    id: 'bat_lmt_ebike_03',
    ubi: 'BPP-2026-FR-LMT-03',
    modelName: 'VeloSpark 720Wh Tube Pack',
    manufacturerName: 'Voltaic Micromobility SAS',
    manufacturerEori: 'FR44901283746',
    manufacturingPlant: 'Lyon Assembly Plant, FR',
    manufacturingDate: '2026-04-20',
    reportingYear: 2026,
    regionCode: 'WEU',
    supplierId: 'prt_cell_dach',
    category: 'LMT',
    chemistry: 'NMC622',
    ratedCapacityWh: 720,
    nominalVoltageMv: 36000,
    massGrams: 3800,
    gtin14: '04260991230039',
    serialNumber: 'FR-LMT-2026-0003',
    mercuryPpm: 0,
    cadmiumPpm: 0,
    leadPpm: 5,
    notifiedBodyVerified: true,
    notifiedBodyId: 'NB-0082-APAVE',
    smelterChainVerified: true,
    expectedLifetimeCycles: 1000,
    initialSohBps: 10000,
    roundTripEfficiencyBps: 9000,
  });

  // 0.72 kWh * 118.0 kgCO2e/kWh = 84,960 gCO2e -> Class E (>105 kg/kWh ceiling!)
  submitCarbonDeclaration(state, lcaActor, {
    id: 'cfd_lmt_ebike_03',
    batteryId: batLmt.id,
    rawMaterialGrams: 48000,
    manufacturingGrams: 30000,
    distributionGrams: 3960,
    endOfLifeGrams: 3000,
  });

  submitRecycledDeclaration(state, lcaActor, {
    id: 'rcd_lmt_ebike_03',
    batteryId: batLmt.id,
    phase: 'PHASE_1_2031',
    cobaltTotalGrams: 180,
    cobaltRecycledGrams: 36, // 20%
    lithiumTotalGrams: 90,
    lithiumRecycledGrams: 9, // 10%
    nickelTotalGrams: 540,
    nickelRecycledGrams: 54, // 10%
  });

  // Battery #4: EV NMC811 95 kWh (NORDIC) — BLOCKED: Awaiting Dual-Control Certification (BPCF1 / BPRC1 / BPDP1)
  const batNordic = registerBattery(state, engineerActor, {
    id: 'bat_ev_nordic_04',
    ubi: 'BPP-2026-SE-EV-04',
    modelName: 'NordicDrive 95kWh Hydro-Cell EV Pack',
    manufacturerName: 'Voltaic Nordic AB',
    manufacturerEori: 'SE559102837401',
    manufacturingPlant: 'Skelleftea Hydro Gigafactory, SE',
    manufacturingDate: '2026-05-05',
    reportingYear: 2026,
    regionCode: 'NORDIC',
    supplierId: 'prt_cell_nordic',
    category: 'EV',
    chemistry: 'NMC811',
    ratedCapacityWh: 95000,
    nominalVoltageMv: 800000,
    massGrams: 510000,
    gtin14: '04260991230046',
    serialNumber: 'SE-EV-2026-0004',
    mercuryPpm: 0,
    cadmiumPpm: 0,
    leadPpm: 0,
    notifiedBodyVerified: true,
    notifiedBodyId: 'NB-0402-RISE',
    smelterChainVerified: true,
    expectedLifetimeCycles: 2500,
    initialSohBps: 10000,
    roundTripEfficiencyBps: 9450,
  });

  // 95 kWh * 52.0 kgCO2e/kWh = 4,940,000 gCO2e -> Class A (hydro-powered cell plant!)
  submitCarbonDeclaration(state, lcaActor, {
    id: 'cfd_ev_nordic_04',
    batteryId: batNordic.id,
    rawMaterialGrams: 3100000,
    manufacturingGrams: 1340000,
    distributionGrams: 220000,
    endOfLifeGrams: 280000,
  });

  submitRecycledDeclaration(state, lcaActor, {
    id: 'rcd_ev_nordic_04',
    batteryId: batNordic.id,
    phase: 'PHASE_1_2031',
    cobaltTotalGrams: 11000,
    cobaltRecycledGrams: 2200, // 20.00%
    lithiumTotalGrams: 9500,
    lithiumRecycledGrams: 950, // 10.00%
    nickelTotalGrams: 62000,
    nickelRecycledGrams: 6200, // 10.00%
  });

  // 3. Seed 1 Compliant Art. 71 Recycling Efficiency Report
  submitRecyclingReport(state, directorActor, {
    id: 'rec_antwerp_01',
    batteryId: batBess.id,
    partnerId: 'prt_rec_benelux',
    regionCode: 'BENELUX',
    wasteChemistry: 'LI_ION',
    targetYear: 2027,
    inputMassGrams: 10000000,
    recoveredOutputMassGrams: 7200000, // 72.00% >= 65%
    materialRecoveryBps: { cobalt: 9400, copper: 9500, nickel: 9300, lithium: 6200 },
  });

  // 4. Seed 10-Year AES-256-GCM Technical Dossier under EU 2023/1542 Art. 38(3) Legal Hold
  storeVaultDocument(state, directorActor, {
    id: 'vdoc_ev_cell_01',
    partnerId: 'prt_cell_dach',
    batteryId: batEv.id,
    regionCode: 'DACH',
    docType: 'CELL_TECHNICAL_DOSSIER',
    title: 'Salzgitter NMC811 Cell Cathode Formulation & UN 38.3 Thermal Propagation Report',
    content: 'UN38_3=PASS;THERMAL_PROPAGATION_ISO6469=PASS;NOTIFIED_BODY=NB-0123-TUV-SUD;CATHODE=NMC811;ELECTROLYTE=LIPF6_EC_EMC',
    legalHold: true,
    legalHoldReason: 'EU 2023/1542 Art. 38(3) 10-Year Statutory Technical Documentation Hold',
  });

  // 5. Seed 2 Zero-Leakage Partner Portal Invites (1 Cell Supplier + 1 Authorized Recycler)
  state.portalInvites.push(
    {
      id: 'inv_sup_dach',
      partnerId: 'prt_cell_dach',
      partnerName: 'Salzgitter CellWorks GmbH',
      partnerType: 'CELL_SUPPLIER',
      regionCode: 'DACH',
      contactEmail: 'lca@salzgitter-cells.de',
      pinHash: hashPin('202691'),
      active: true,
      createdBy: directorActor.email,
      createdAt: '2026-03-01T10:00:00.000Z',
    },
    {
      id: 'inv_rec_benelux',
      partnerId: 'prt_rec_benelux',
      partnerName: 'Antwerp Circular Hydromet NV',
      partnerType: 'AUTHORIZED_RECYCLER',
      regionCode: 'BENELUX',
      contactEmail: 'ops@antwerp-hydromet.be',
      pinHash: hashPin('912026'),
      active: true,
      createdBy: directorActor.email,
      createdAt: '2026-03-01T10:05:00.000Z',
    }
  );

  appendAudit(state, {
    action: 'system.seeded',
    actor: systemActor,
    details: {
      batteries: state.batteries.length,
      partners: state.partners.length,
      passports: state.passports.length,
    },
  });

  return state;
}

module.exports = { createInitialState };
