'use strict';

const { ensureSigningKeys, hashPin, signCertificate, appendAudit } = require('./security');
const { validatePlotGeoJson } = require('./geo-engine');
const { evaluatePlotCutoffAndLegality } = require('./risk-engine');
const { ensureVaultState, storeVaultDocument } = require('./vault-engine');

function createInitialState() {
  const systemActor = { id: 'sys_seed', name: 'EUDRForge Bootstrap', email: 'system@eudrforge.local', role: 'ADMIN' };
  const directorActor = { id: 'usr_dir', name: 'Elena Vance', email: 'elena.vance@hanseatic.eu', role: 'COMPLIANCE_DIRECTOR' };
  const officerActor = { id: 'usr_off', name: 'Lukas Weber', email: 'lukas.weber@hanseatic.eu', role: 'EUDR_OFFICER' };

  const state = {
    meta: {
      product: 'EUDRForge',
      version: '1.0.0',
      regulation: 'EU 2023/1115 (EUDR)',
      cutoffDate: '2020-12-31',
      createdAt: new Date().toISOString(),
    },
    apiKeys: {
      ed_admin_key: {
        id: 'usr_admin',
        name: 'System Admin',
        email: 'admin@hanseatic.eu',
        role: 'ADMIN',
        regionScope: 'GLOBAL',
      },
      ed_director_key: {
        id: 'usr_dir',
        name: 'Elena Vance',
        email: 'elena.vance@hanseatic.eu',
        role: 'COMPLIANCE_DIRECTOR',
        regionScope: 'GLOBAL',
      },
      ed_officer_key: {
        id: 'usr_off',
        name: 'Lukas Weber',
        email: 'lukas.weber@hanseatic.eu',
        role: 'EUDR_OFFICER',
        regionScope: 'GLOBAL',
      },
      ed_gis_key: {
        id: 'usr_gis',
        name: 'Minh Nguyen',
        email: 'minh.nguyen@hanseatic.eu',
        role: 'GIS_ANALYST',
        regionScope: 'GLOBAL',
      },
      ed_sea_key: {
        id: 'usr_sea',
        name: 'Tran Bao',
        email: 'tran.bao@hanseatic.eu',
        role: 'SEA_SOURCING_MGR',
        regionScope: 'SEA',
      },
      ed_auditor_key: {
        id: 'usr_aud',
        name: 'Dr. Clara Lindqvist',
        email: 'clara.lindqvist@tuv-audit.eu',
        role: 'AUDITOR',
        regionScope: 'GLOBAL',
      },
    },
    countryBenchmarks: [
      { countryCode: 'DE', subnationalCode: null, tier: 'LOW', inspectionQuotaPct: 1, notes: 'EU Member State — Art. 13 Simplified DD eligible' },
      { countryCode: 'FR', subnationalCode: null, tier: 'LOW', inspectionQuotaPct: 1, notes: 'EU Member State — Art. 13 Simplified DD eligible' },
      { countryCode: 'SE', subnationalCode: null, tier: 'LOW', inspectionQuotaPct: 1, notes: 'EU Member State — Art. 13 Simplified DD eligible' },
      { countryCode: 'CA', subnationalCode: null, tier: 'LOW', inspectionQuotaPct: 1, notes: 'Art. 29 Low Risk Benchmark' },
      { countryCode: 'VN', subnationalCode: null, tier: 'STANDARD', inspectionQuotaPct: 3, notes: 'Central Highlands coffee & rubber — Art. 29 Standard Risk' },
      { countryCode: 'ID', subnationalCode: null, tier: 'STANDARD', inspectionQuotaPct: 3, notes: 'Palm oil & rubber — Art. 29 Standard Risk' },
      { countryCode: 'CO', subnationalCode: null, tier: 'STANDARD', inspectionQuotaPct: 3, notes: 'Coffee & cocoa — Art. 29 Standard Risk' },
      { countryCode: 'CI', subnationalCode: null, tier: 'STANDARD', inspectionQuotaPct: 3, notes: 'West Africa cocoa — Art. 29 Standard Risk' },
      { countryCode: 'BR', subnationalCode: null, tier: 'STANDARD', inspectionQuotaPct: 3, notes: 'Brazil national default' },
      { countryCode: 'BR', subnationalCode: 'BR-PA', tier: 'HIGH', inspectionQuotaPct: 9, notes: 'Para Amazon Biome — Art. 29 High Risk (9% inspection quota)' },
      { countryCode: 'MM', subnationalCode: null, tier: 'HIGH', inspectionQuotaPct: 9, notes: 'Art. 29 High Risk Benchmark' },
    ],
    protectedZones: [
      {
        id: 'zone_tai_np',
        name: 'Tai National Park Biosphere Reserve',
        countryCode: 'CI',
        designation: 'UNESCO World Heritage Protected Forest',
        geometry: {
          type: 'Polygon',
          coordinates: [
            [
              [-7.380001, 5.750001],
              [-7.220001, 5.750001],
              [-7.220001, 5.910001],
              [-7.380001, 5.910001],
              [-7.380001, 5.750001],
            ],
          ],
        },
      },
    ],
    exporters: [
      {
        id: 'exp_vn_daklak',
        name: 'Dak Lak Highland Arabica & Robusta Coop',
        countryCode: 'VN',
        regionCode: 'SEA',
        commodities: ['COFFEE'],
        contactEmail: 'compliance@daklakcoop.vn',
        registrationNumber: 'VN-MST-6001234567',
        status: 'VERIFIED',
        createdAt: '2026-01-10T08:00:00.000Z',
      },
      {
        id: 'exp_de_bavaria',
        name: 'Bayerische Forstbetriebe GmbH',
        countryCode: 'DE',
        regionCode: 'EU',
        commodities: ['WOOD'],
        contactEmail: 'eudr@bayernforst.de',
        registrationNumber: 'DE-HRB-904812',
        status: 'VERIFIED',
        createdAt: '2026-01-12T08:00:00.000Z',
      },
      {
        id: 'exp_ci_sanpedro',
        name: 'San Pedro Cacao Union SARL',
        countryCode: 'CI',
        regionCode: 'WEST_AFRICA',
        commodities: ['COCOA'],
        contactEmail: 'traceability@sanpedrocacao.ci',
        registrationNumber: 'CI-ABJ-2024-8821',
        status: 'UNDER_REVIEW',
        createdAt: '2026-01-15T08:00:00.000Z',
      },
      {
        id: 'exp_br_para',
        name: 'Amazonia Agro Soy Exportadora Ltda',
        countryCode: 'BR',
        regionCode: 'LATAM',
        commodities: ['SOY'],
        contactEmail: 'esg@amazoniaagro.br',
        registrationNumber: 'BR-CNPJ-12345678000195',
        status: 'UNDER_REVIEW',
        createdAt: '2026-01-20T08:00:00.000Z',
      },
    ],
    plots: [],
    shipments: [],
    riskAssessments: [],
    substantiatedConcerns: [],
    ddsStatements: [],
    waivers: [],
    regionFreezes: {},
    radarSweeps: [],
    portalInvites: [],
    portalSubmissions: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensureVaultState(state);

  // Seed Plot 1: Vietnam Dak Lak Coffee Polygon (~6.15 ha, CCW RFC 7946, 6 decimals, deforestation-free, Certified EDPL1)
  const vnGeometry = {
    type: 'Polygon',
    coordinates: [
      [
        [108.041234, 12.665123],
        [108.043512, 12.665123],
        [108.043512, 12.667345],
        [108.041234, 12.667345],
        [108.041234, 12.665123],
      ],
    ],
  };
  const vnVal = validatePlotGeoJson(vnGeometry, { commodity: 'COFFEE', protectedZones: state.protectedZones });
  const pltVn = {
    id: 'plt_vn_coffee_01',
    plotCode: 'VN-DLK-001',
    name: 'Cu Mgar Robusta Plot A1 (Dak Lak)',
    exporterId: 'exp_vn_daklak',
    regionCode: 'SEA',
    countryCode: 'VN',
    subnationalCode: null,
    commodity: 'COFFEE',
    geometry: vnGeometry,
    declaredAreaSqm: vnVal.geodesicAreaSqm,
    validation: vnVal,
    maxHarvestCapacityGrams: String((BigInt(vnVal.geodesicAreaSqm) * 5500n) / 10n),
    baselineCanopy2020Pct: 12,
    currentCanopyPct: 12,
    canopyLossPost2020Bps: 0,
    groundTruthCleared: false,
    primaryForestConvertedToPlantation: false,
    indigenousTerritoryOverlap: false,
    harvestDate: '2026-02-15',
    legality: {
      landTenureVerified: true,
      fpicVerified: true,
      environmentalCompliance: true,
      landTitleRef: 'VN-LURC-DLK-2018-44912',
    },
    status: 'CERTIFIED',
    deforestationFreeVerified: true,
    createdBy: officerActor.email,
    createdById: officerActor.id,
    certifiedBy: directorActor.email,
    certifiedAt: '2026-03-01T10:00:00.000Z',
    createdAt: '2026-02-20T09:00:00.000Z',
  };
  pltVn.cutoffEvaluation = evaluatePlotCutoffAndLegality(pltVn, state);
  pltVn.certificate = signCertificate(state, 'EDPL1', {
    plotId: pltVn.id,
    plotCode: pltVn.plotCode,
    commodity: pltVn.commodity,
    countryCode: pltVn.countryCode,
    areaHectares: vnVal.areaHectaresDisplay,
    geodesicAreaSqm: vnVal.geodesicAreaSqm,
    deforestationFreePost2020: true,
    certifiedBy: directorActor.email,
  });

  // Seed Plot 2: Germany Bavaria Spruce Wood Polygon (~11.4 ha, LOW risk -> Art. 13 Simplified DD eligible)
  const deGeometry = {
    type: 'Polygon',
    coordinates: [
      [
        [11.581123, 48.135123],
        [11.586123, 48.135123],
        [11.586123, 48.137891],
        [11.581123, 48.137891],
        [11.581123, 48.135123],
      ],
    ],
  };
  const deVal = validatePlotGeoJson(deGeometry, { commodity: 'WOOD', protectedZones: state.protectedZones });
  const pltDe = {
    id: 'plt_de_wood_01',
    plotCode: 'DE-BY-042',
    name: 'Ebersberger Forst Compartment 42',
    exporterId: 'exp_de_bavaria',
    regionCode: 'EU',
    countryCode: 'DE',
    subnationalCode: null,
    commodity: 'WOOD',
    geometry: deGeometry,
    declaredAreaSqm: deVal.geodesicAreaSqm,
    validation: deVal,
    maxHarvestCapacityGrams: String((BigInt(deVal.geodesicAreaSqm) * 450000n) / 10n),
    baselineCanopy2020Pct: 86,
    currentCanopyPct: 86,
    canopyLossPost2020Bps: 0,
    groundTruthCleared: false,
    primaryForestConvertedToPlantation: false,
    indigenousTerritoryOverlap: false,
    harvestDate: '2026-03-10',
    legality: {
      landTenureVerified: true,
      fpicVerified: true,
      environmentalCompliance: true,
      landTitleRef: 'DE-FSC-PEFC-2026-0042',
    },
    status: 'CERTIFIED',
    deforestationFreeVerified: true,
    createdBy: officerActor.email,
    createdById: officerActor.id,
    certifiedBy: directorActor.email,
    certifiedAt: '2026-03-15T10:00:00.000Z',
    createdAt: '2026-03-11T09:00:00.000Z',
  };
  pltDe.cutoffEvaluation = evaluatePlotCutoffAndLegality(pltDe, state);
  pltDe.certificate = signCertificate(state, 'EDPL1', {
    plotId: pltDe.id,
    plotCode: pltDe.plotCode,
    commodity: pltDe.commodity,
    countryCode: pltDe.countryCode,
    areaHectares: deVal.areaHectaresDisplay,
    geodesicAreaSqm: deVal.geodesicAreaSqm,
    deforestationFreePost2020: true,
    certifiedBy: directorActor.email,
  });

  // Seed Plot 3: Ivory Coast Cocoa Point (2.5 ha <= 4ha -> Point allowed, BUT post-2020 canopy loss alert!)
  const ciGeometry = {
    type: 'Point',
    coordinates: [-6.642318, 4.748512],
  };
  const ciVal = validatePlotGeoJson(ciGeometry, {
    commodity: 'COCOA',
    declaredAreaSqm: 25000,
    protectedZones: state.protectedZones,
  });
  const pltCi = {
    id: 'plt_ci_cocoa_01',
    plotCode: 'CI-SP-019',
    name: 'San Pedro Smallholder Parcel 19',
    exporterId: 'exp_ci_sanpedro',
    regionCode: 'WEST_AFRICA',
    countryCode: 'CI',
    subnationalCode: null,
    commodity: 'COCOA',
    geometry: ciGeometry,
    declaredAreaSqm: '25000',
    validation: ciVal,
    maxHarvestCapacityGrams: String((25000n * 3500n) / 10n),
    baselineCanopy2020Pct: 68,
    currentCanopyPct: 49,
    canopyLossPost2020Bps: 1900, // 19.00% post-2020 deforestation alert!
    groundTruthCleared: false,
    primaryForestConvertedToPlantation: false,
    indigenousTerritoryOverlap: false,
    harvestDate: '2026-04-01',
    legality: {
      landTenureVerified: true,
      fpicVerified: true,
      environmentalCompliance: true,
      landTitleRef: 'CI-COOP-2025-190',
    },
    status: 'ALERT_DEFORESTATION',
    deforestationFreeVerified: false,
    createdBy: officerActor.email,
    createdById: officerActor.id,
    createdAt: '2026-04-05T09:00:00.000Z',
  };
  pltCi.cutoffEvaluation = evaluatePlotCutoffAndLegality(pltCi, state);

  // Seed Plot 4: Brazil Para Soy Polygon (~24 ha, HIGH risk subnational BR-PA, deforestation-free, awaits RMAP)
  const brGeometry = {
    type: 'Polygon',
    coordinates: [
      [
        [-54.712345, -2.441234],
        [-54.707345, -2.441234],
        [-54.707345, -2.437234],
        [-54.712345, -2.437234],
        [-54.712345, -2.441234],
      ],
    ],
  };
  const brVal = validatePlotGeoJson(brGeometry, { commodity: 'SOY', protectedZones: state.protectedZones });
  const pltBr = {
    id: 'plt_br_soy_01',
    plotCode: 'BR-PA-108',
    name: 'Santarem CAR-Registered Soy Block 108',
    exporterId: 'exp_br_para',
    regionCode: 'LATAM',
    countryCode: 'BR',
    subnationalCode: 'BR-PA',
    commodity: 'SOY',
    geometry: brGeometry,
    declaredAreaSqm: brVal.geodesicAreaSqm,
    validation: brVal,
    maxHarvestCapacityGrams: String((BigInt(brVal.geodesicAreaSqm) * 6000n) / 10n),
    baselineCanopy2020Pct: 5,
    currentCanopyPct: 5,
    canopyLossPost2020Bps: 0,
    groundTruthCleared: false,
    primaryForestConvertedToPlantation: false,
    indigenousTerritoryOverlap: false,
    harvestDate: '2026-05-01',
    legality: {
      landTenureVerified: true,
      fpicVerified: true,
      environmentalCompliance: true,
      landTitleRef: 'BR-CAR-PA-1506807-99281A',
    },
    status: 'CERTIFIED',
    deforestationFreeVerified: true,
    createdBy: officerActor.email,
    createdById: officerActor.id,
    certifiedBy: directorActor.email,
    certifiedAt: '2026-05-10T10:00:00.000Z',
    createdAt: '2026-05-02T09:00:00.000Z',
  };
  pltBr.cutoffEvaluation = evaluatePlotCutoffAndLegality(pltBr, state);
  pltBr.certificate = signCertificate(state, 'EDPL1', {
    plotId: pltBr.id,
    plotCode: pltBr.plotCode,
    commodity: pltBr.commodity,
    countryCode: pltBr.countryCode,
    areaHectares: brVal.areaHectaresDisplay,
    geodesicAreaSqm: brVal.geodesicAreaSqm,
    deforestationFreePost2020: true,
    certifiedBy: directorActor.email,
  });

  state.plots.push(pltVn, pltDe, pltCi, pltBr);

  // Seed 4 Shipments
  state.shipments.push(
    {
      id: 'shp_vn_coffee_2026',
      shipmentRef: 'SHP-2026-VN-COF-01',
      exporterId: 'exp_vn_daklak',
      regionCode: 'SEA',
      reportingYear: 2026,
      commodity: 'COFFEE',
      hsCode: '09011100',
      description: 'Vietnamese Green Robusta Coffee Beans (Grade 1, 18,000 kg container)',
      scientificName: 'Coffea canephora',
      operatorName: 'Hanseatic Sustainable Commodities GmbH',
      operatorEori: 'DE8492017462910',
      netMassGrams: '18000000', // 18,000.000 kg (well within ~6.15ha * 5,500kg/ha = ~33,825 kg ceiling)
      plotAllocations: [{ plotId: 'plt_vn_coffee_01', allocatedMassGrams: '18000000' }],
      upstreamDdsRefs: [],
      createdAt: '2026-03-02T09:00:00.000Z',
    },
    {
      id: 'shp_de_wood_2026',
      shipmentRef: 'SHP-2026-DE-WOD-02',
      exporterId: 'exp_de_bavaria',
      regionCode: 'EU',
      reportingYear: 2026,
      commodity: 'WOOD',
      hsCode: '44071200',
      description: 'Kiln-Dried Bavarian Spruce Sawn Timber (42,000 kg)',
      scientificName: 'Picea abies',
      operatorName: 'Hanseatic Sustainable Commodities GmbH',
      operatorEori: 'DE8492017462910',
      netMassGrams: '42000000',
      plotAllocations: [{ plotId: 'plt_de_wood_01', allocatedMassGrams: '42000000' }],
      upstreamDdsRefs: [],
      createdAt: '2026-03-18T09:00:00.000Z',
    },
    {
      id: 'shp_ci_cocoa_2026',
      shipmentRef: 'SHP-2026-CI-COC-03',
      exporterId: 'exp_ci_sanpedro',
      regionCode: 'WEST_AFRICA',
      reportingYear: 2026,
      commodity: 'COCOA',
      hsCode: '18010000',
      description: 'Fermented West African Cocoa Beans (5,000 kg — BLOCKED by post-2020 deforestation alert)',
      scientificName: 'Theobroma cacao',
      operatorName: 'Hanseatic Sustainable Commodities GmbH',
      operatorEori: 'DE8492017462910',
      netMassGrams: '5000000',
      plotAllocations: [{ plotId: 'plt_ci_cocoa_01', allocatedMassGrams: '5000000' }],
      upstreamDdsRefs: [],
      createdAt: '2026-04-06T09:00:00.000Z',
    },
    {
      id: 'shp_br_soy_2026',
      shipmentRef: 'SHP-2026-BR-SOY-04',
      exporterId: 'exp_br_para',
      regionCode: 'LATAM',
      reportingYear: 2026,
      commodity: 'SOY',
      hsCode: '12019000',
      description: 'Para Non-GMO Soybeans (80,000 kg — HIGH risk region awaiting Art. 11 RMAP)',
      scientificName: 'Glycine max',
      operatorName: 'Hanseatic Sustainable Commodities GmbH',
      operatorEori: 'DE8492017462910',
      netMassGrams: '80000000',
      plotAllocations: [{ plotId: 'plt_br_soy_01', allocatedMassGrams: '80000000' }],
      upstreamDdsRefs: [],
      createdAt: '2026-05-12T09:00:00.000Z',
    }
  );

  // Pre-certify DDS for Vietnam Coffee & German Wood so 2/4 shipments PASS Customs Gate out of the box
  const { compileDdsStatement, certifyDdsStatement } = require('./dds-engine');
  const ddsVn = compileDdsStatement(state, officerActor, { shipmentId: 'shp_vn_coffee_2026' });
  certifyDdsStatement(state, directorActor, ddsVn.id);

  const ddsDe = compileDdsStatement(state, officerActor, { shipmentId: 'shp_de_wood_2026' });
  certifyDdsStatement(state, directorActor, ddsDe.id);

  // Seed 1 Vault Document (5-Year EUDR Art. 12(3) Land Tenure Deed under legal hold)
  storeVaultDocument(state, directorActor, {
    id: 'vdoc_vn_tenure_01',
    exporterId: 'exp_vn_daklak',
    shipmentId: 'shp_vn_coffee_2026',
    plotId: 'plt_vn_coffee_01',
    regionCode: 'SEA',
    docType: 'LAND_TENURE_DEED',
    title: 'Dak Lak LURC Land-Use Certificate & Sentinel-2 2020-12-31 Baseline',
    content: 'LURC_REF=VN-LURC-DLK-2018-44912;PARCEL=VN-DLK-001;SENTINEL2_2020_CANOPY=12%;POST_2020_LOSS=0.00%',
    legalHold: true,
    legalHoldReason: 'EU 2023/1115 Art. 12(3) 5-Year Statutory Due Diligence Retention Hold',
  });

  // Seed 1 Exporter Portal Invite (PIN: 202690)
  state.portalInvites.push({
    id: 'inv_vn_daklak',
    exporterId: 'exp_vn_daklak',
    exporterName: 'Dak Lak Highland Arabica & Robusta Coop',
    regionCode: 'SEA',
    contactEmail: 'compliance@daklakcoop.vn',
    pinHash: hashPin('202690'),
    active: true,
    createdBy: directorActor.email,
    createdAt: '2026-03-01T12:00:00.000Z',
  });

  appendAudit(state, {
    action: 'system.seeded',
    actor: systemActor,
    details: {
      shipments: state.shipments.length,
      plots: state.plots.length,
      ddsStatements: state.ddsStatements.length,
    },
  });

  return state;
}

module.exports = { createInitialState };
