'use strict';

const { ensureSigningKeys, hashPin, signCertificate, appendAudit } = require('./security');
const { storeVaultDocument } = require('./vault-engine');

function createInitialState() {
  const state = {
    meta: {
      product: 'ReachForge',
      version: '1.0.0',
      initializedAt: new Date().toISOString(),
    },
    apiKeys: [
      { key: 'rf_admin_key', id: 'usr_admin', name: 'Global Admin', email: 'admin@reachforge.local', role: 'ADMIN', regionScope: 'ALL' },
      { key: 'rf_director_key', id: 'usr_director', name: 'Elena Vance (Compliance Director)', email: 'director@reachforge.local', role: 'COMPLIANCE_DIRECTOR', regionScope: 'ALL' },
      { key: 'rf_regmgr_key', id: 'usr_regmgr', name: 'Marcus Lindqvist (Regulatory Mgr)', email: 'regmgr@reachforge.local', role: 'REGULATORY_MGR', regionScope: 'ALL' },
      { key: 'rf_mateng_key', id: 'usr_mateng', name: 'Priya Nair (Materials Engineer)', email: 'mateng@reachforge.local', role: 'MATERIALS_ENG', regionScope: 'ALL' },
      { key: 'rf_eumgr_key', id: 'usr_eumgr', name: 'Lukas Weber (EU Regulatory Mgr)', email: 'eu.mgr@reachforge.local', role: 'EU_REGULATORY_MGR', regionScope: 'EU' },
      { key: 'rf_auditor_key', id: 'usr_auditor', name: 'External Notified Body Auditor', email: 'auditor@reachforge.local', role: 'AUDITOR', regionScope: 'ALL' },
    ],
    regionFreezes: {},
    substances: [],
    exemptions: [],
    suppliers: [],
    products: [],
    declarations: [],
    labReports: [],
    caps: [],
    scipDossiers: [],
    waivers: [],
    radarSweeps: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
  };

  ensureSigningKeys(state);
  const sysActor = { id: 'usr_system', name: 'System Seed', email: 'system@reachforge.local', role: 'ADMIN' };

  // 1. Seed official regulated substances (all mathematically valid CAS check digits)
  const seededSubstances = [
    {
      id: 'sub_pb',
      casNumber: '7439-92-1',
      ecNumber: '231-100-4',
      name: 'Lead (Pb)',
      rohsRestricted: true,
      rohsLimitPpm: 1000,
      reachSvhc: true,
      svhcInclusionDate: '2018-06-27',
      reachAnnexXVII: false,
      tscaPbt: false,
      pfasFamily: false,
      pfasPopBanned: false,
    },
    {
      id: 'sub_cd',
      casNumber: '7440-43-9',
      ecNumber: '231-152-8',
      name: 'Cadmium (Cd)',
      rohsRestricted: true,
      rohsLimitPpm: 100,
      reachSvhc: true,
      svhcInclusionDate: '2013-06-20',
      reachAnnexXVII: false,
      tscaPbt: false,
      pfasFamily: false,
      pfasPopBanned: false,
    },
    {
      id: 'sub_dehp',
      casNumber: '117-81-7',
      ecNumber: '204-211-0',
      name: 'Bis(2-ethylhexyl) phthalate (DEHP)',
      rohsRestricted: true,
      rohsLimitPpm: 1000,
      reachSvhc: true,
      svhcInclusionDate: '2008-10-28',
      reachAnnexXVII: false,
      tscaPbt: false,
      pfasFamily: false,
      pfasPopBanned: false,
    },
    {
      id: 'sub_pbo',
      casNumber: '1317-36-8',
      ecNumber: '215-267-0',
      name: 'Lead monoxide (PbO)',
      rohsRestricted: false,
      rohsLimitPpm: null,
      reachSvhc: true,
      svhcInclusionDate: '2012-12-19',
      reachAnnexXVII: false,
      tscaPbt: false,
      pfasFamily: false,
      pfasPopBanned: false,
    },
    {
      id: 'sub_pip31',
      casNumber: '68937-41-7',
      ecNumber: '273-066-3',
      name: 'Phenol, isopropylated phosphate (3:1) [PIP (3:1)]',
      rohsRestricted: false,
      rohsLimitPpm: null,
      reachSvhc: false,
      reachAnnexXVII: false,
      tscaPbt: true,
      pfasFamily: false,
      pfasPopBanned: false,
    },
    {
      id: 'sub_pfoa',
      casNumber: '335-67-1',
      ecNumber: '206-397-9',
      name: 'Perfluorooctanoic acid (PFOA)',
      rohsRestricted: false,
      rohsLimitPpm: null,
      reachSvhc: true,
      svhcInclusionDate: '2013-06-20',
      reachAnnexXVII: false,
      tscaPbt: false,
      pfasFamily: true,
      pfasPopBanned: true,
    },
    {
      id: 'sub_ptfe',
      casNumber: '9002-84-0',
      ecNumber: '618-337-2',
      name: 'Polytetrafluoroethylene (PTFE Fluoropolymer)',
      rohsRestricted: false,
      rohsLimitPpm: null,
      reachSvhc: false,
      reachAnnexXVII: false,
      tscaPbt: false,
      pfasFamily: true,
      pfasPopBanned: false,
    },
    {
      id: 'sub_bpa',
      casNumber: '80-05-7',
      ecNumber: '201-245-8',
      name: '4,4\'-isopropylidenediphenol (Bisphenol A)',
      rohsRestricted: false,
      rohsLimitPpm: null,
      reachSvhc: true,
      svhcInclusionDate: '2017-01-12',
      reachAnnexXVII: true,
      annexXVIILimitPpm: 200,
      tscaPbt: false,
      pfasFamily: false,
      pfasPopBanned: false,
    },
  ];

  for (const s of seededSubstances) {
    state.substances.push({
      ...s,
      status: 'CERTIFIED',
      createdBy: 'system@reachforge.local',
      createdByIdentity: 'usr_system',
      createdAt: '2026-01-10T08:00:00.000Z',
      certifiedBy: 'director@reachforge.local',
      certifiedAt: '2026-01-10T08:05:00.000Z',
      certificate: signCertificate(state, 'RFSB1', {
        substanceId: s.id,
        casNumber: s.casNumber,
        name: s.name,
        rohsRestricted: s.rohsRestricted,
        reachSvhc: s.reachSvhc,
        tscaPbt: s.tscaPbt,
        pfasFamily: s.pfasFamily,
        certifiedBy: 'director@reachforge.local',
      }),
    });
  }

  // 2. Seed RoHS Annex III Exemptions (Active, Expiring Soon, and Expired for realistic testing)
  state.exemptions.push(
    {
      id: 'exm_6c',
      code: '6(c)',
      annex: 'ANNEX_III',
      description: 'Copper alloy containing up to 4% lead by weight',
      applicableCas: ['7439-92-1'],
      maxPpmAllowed: 40000,
      expiresAt: '2027-06-30T23:59:59.000Z',
      renewalSubmitted: true,
      renewalPendingGrace: false,
      createdBy: 'system@reachforge.local',
      createdAt: '2026-01-10T08:00:00.000Z',
    },
    {
      id: 'exm_7ci',
      code: '7(c)-I',
      annex: 'ANNEX_III',
      description: 'Electrical and electronic components containing lead in a glass or ceramic other than dielectric ceramic in capacitors',
      applicableCas: ['7439-92-1', '1317-36-8'],
      maxPpmAllowed: 100000,
      expiresAt: '2027-12-31T23:59:59.000Z',
      renewalSubmitted: true,
      renewalPendingGrace: false,
      createdBy: 'system@reachforge.local',
      createdAt: '2026-01-10T08:00:00.000Z',
    },
    {
      id: 'exm_15a_exp',
      code: '15(a)-LEGACY',
      annex: 'ANNEX_III',
      description: 'Legacy expired flip-chip lead solder exemption (expired without grace)',
      applicableCas: ['7439-92-1'],
      maxPpmAllowed: 850000,
      expiresAt: '2025-07-21T23:59:59.000Z',
      renewalSubmitted: false,
      renewalPendingGrace: false,
      createdBy: 'system@reachforge.local',
      createdAt: '2026-01-10T08:00:00.000Z',
    }
  );

  // 3. Seed Suppliers across EU and US regions
  state.suppliers.push(
    {
      id: 'sup_eu_nordic',
      code: 'SUP-NORDIC-EU',
      name: 'Nordic Precision Connectors GmbH',
      countryCode: 'DE',
      regionCode: 'EU',
      contactEmail: 'reach@nordic-connectors.example.de',
      tier: 1,
      iso17025LabPartner: 'TÜV Rheinland ISO 17025',
      createdBy: 'system@reachforge.local',
      createdAt: '2026-01-12T09:00:00.000Z',
    },
    {
      id: 'sup_us_pacific',
      code: 'SUP-PACIFIC-US',
      name: 'Pacific Cable & Harness Corp',
      countryCode: 'US',
      regionCode: 'US',
      contactEmail: 'compliance@pacific-cable.example.com',
      tier: 1,
      iso17025LabPartner: 'UL Solutions Analytical Lab',
      createdBy: 'system@reachforge.local',
      createdAt: '2026-01-12T09:05:00.000Z',
    }
  );

  // 4. Seed Products:
  //    - PROD-EU-GATEWAY (EU region, PASSES RoHS 3 with valid Annex III 6(c) exemption on brass pin; triggers O5A SVHC > 0.1% for SCIP)
  //    - PROD-US-SENSOR (US region, BLOCKED due to TSCA 6(h) PIP (3:1) in cable jacket)
  state.products.push(
    {
      id: 'prod_eu_gw',
      sku: 'IOT-GW-EU-200',
      name: 'Industrial IoT Edge Gateway (EU/UK/US)',
      regionCode: 'EU',
      rohsCategory: 'CAT_9_INDUSTRIAL_MONITORING',
      taricCode: '8517620000',
      targetMarkets: ['EU', 'UK', 'US'],
      bomLines: [
        {
          partNumber: 'CONN-BRASS-6C',
          description: 'Machined Brass Coaxial Connector Pin',
          supplierId: 'sup_eu_nordic',
          articleMassUg: 10000000, // 10 g
          quantity: 2,
          taricCode: '8536691000',
        },
        {
          partNumber: 'PCB-SAC305-MAIN',
          description: 'Lead-Free SAC305 Main Control PCBA',
          supplierId: 'sup_eu_nordic',
          articleMassUg: 50000000, // 50 g
          quantity: 1,
          taricCode: '8542319000',
        },
      ],
      createdBy: 'system@reachforge.local',
      createdAt: '2026-01-15T10:00:00.000Z',
    },
    {
      id: 'prod_us_sensor',
      sku: 'TEMP-SENS-US-900',
      name: 'High-Temp Industrial Probe (US Market)',
      regionCode: 'US',
      rohsCategory: 'CAT_9_INDUSTRIAL_MONITORING',
      taricCode: '9025190000',
      targetMarkets: ['US', 'EU'],
      bomLines: [
        {
          partNumber: 'CABLE-PVC-PIP',
          description: 'Flame-Retardant PVC Sensor Cable Assembly',
          supplierId: 'sup_us_pacific',
          articleMassUg: 20000000, // 20 g
          quantity: 1,
          taricCode: '8544429090',
        },
      ],
      createdBy: 'system@reachforge.local',
      createdAt: '2026-01-15T10:15:00.000Z',
    }
  );

  // 5. Seed Certified IPC-1752A FMD Declarations
  const fmd1 = {
    id: 'fmd_brass_6c',
    supplierId: 'sup_eu_nordic',
    supplierCode: 'SUP-NORDIC-EU',
    supplierName: 'Nordic Precision Connectors GmbH',
    regionCode: 'EU',
    partNumber: 'CONN-BRASS-6C',
    reportingYear: 2026,
    revision: 1,
    ipcClass: 'CLASS_D',
    ipcVersion: '2.0',
    partTotalMassUg: 10000000,
    declaredMaterialsMassUg: 10000000,
    massBalanceDriftBps: 0,
    materials: [
      {
        materialName: 'C36000 Free-Machining Brass Alloy',
        homogeneousMaterialMassUg: 10000000,
        substances: [
          { casNumber: '7440-50-8', substanceName: 'Copper', substanceMassUg: 9700000 },
          { casNumber: '7439-92-1', substanceName: 'Lead (Pb)', substanceMassUg: 300000, rohsExemptionCode: '6(c)' }, // 30,000 ppm (3% w/w): Exempt under RoHS 6(c), triggers REACH SVHC O5A (>1000 ppm)
        ],
      },
    ],
    signatoryName: 'Dr. Hans Richter',
    safeUseInstructions: 'Contains Lead (CAS 7439-92-1) in machined brass alloy >0.1% w/w. Recycle through WEEE-certified metal recovery.',
    scipMaterialCategory: 'Metal > Copper alloy',
    lintSummary: { passed: true, issueCount: 0, warningCount: 1, issues: [], warnings: [] },
    status: 'CERTIFIED',
    submittedVia: 'INTERNAL_STUDIO',
    createdBy: 'mateng@reachforge.local',
    createdByIdentity: 'usr_mateng',
    createdAt: '2026-01-16T09:00:00.000Z',
    certifiedBy: 'director@reachforge.local',
    certifiedAt: '2026-01-16T10:00:00.000Z',
  };
  fmd1.certificate = signCertificate(state, 'RFFM1', {
    declarationId: fmd1.id,
    supplierId: fmd1.supplierId,
    partNumber: fmd1.partNumber,
    reportingYear: 2026,
    ipcClass: 'CLASS_D',
    certifiedBy: fmd1.certifiedBy,
  });

  const fmd2 = {
    id: 'fmd_pcb_sac305',
    supplierId: 'sup_eu_nordic',
    supplierCode: 'SUP-NORDIC-EU',
    supplierName: 'Nordic Precision Connectors GmbH',
    regionCode: 'EU',
    partNumber: 'PCB-SAC305-MAIN',
    reportingYear: 2026,
    revision: 1,
    ipcClass: 'CLASS_D',
    ipcVersion: '2.0',
    partTotalMassUg: 50000000,
    declaredMaterialsMassUg: 50000000,
    massBalanceDriftBps: 0,
    materials: [
      {
        materialName: 'SAC305 Lead-Free Solder & Copper Trace',
        homogeneousMaterialMassUg: 50000000,
        substances: [
          { casNumber: '7440-31-5', substanceName: 'Tin', substanceMassUg: 30000000 },
          { casNumber: '7440-50-8', substanceName: 'Copper', substanceMassUg: 18500000 },
          { casNumber: '7440-22-4', substanceName: 'Silver', substanceMassUg: 1500000 },
        ],
      },
    ],
    signatoryName: 'Dr. Hans Richter',
    safeUseInstructions: 'SVHC-free RoHS 3 compliant PCBA.',
    scipMaterialCategory: 'Electronic component > Printed circuit board',
    lintSummary: { passed: true, issueCount: 0, warningCount: 0, issues: [], warnings: [] },
    status: 'CERTIFIED',
    submittedVia: 'INTERNAL_STUDIO',
    createdBy: 'mateng@reachforge.local',
    createdByIdentity: 'usr_mateng',
    createdAt: '2026-01-16T09:15:00.000Z',
    certifiedBy: 'director@reachforge.local',
    certifiedAt: '2026-01-16T10:15:00.000Z',
  };
  fmd2.certificate = signCertificate(state, 'RFFM1', {
    declarationId: fmd2.id,
    supplierId: fmd2.supplierId,
    partNumber: fmd2.partNumber,
    reportingYear: 2026,
    ipcClass: 'CLASS_D',
    certifiedBy: fmd2.certifiedBy,
  });

  const fmd3 = {
    id: 'fmd_cable_pip',
    supplierId: 'sup_us_pacific',
    supplierCode: 'SUP-PACIFIC-US',
    supplierName: 'Pacific Cable & Harness Corp',
    regionCode: 'US',
    partNumber: 'CABLE-PVC-PIP',
    reportingYear: 2026,
    revision: 1,
    ipcClass: 'CLASS_D',
    ipcVersion: '2.0',
    partTotalMassUg: 20000000,
    declaredMaterialsMassUg: 20000000,
    massBalanceDriftBps: 0,
    materials: [
      {
        materialName: 'PVC Outer Cable Jacket',
        homogeneousMaterialMassUg: 20000000,
        substances: [
          { casNumber: '7440-50-8', substanceName: 'Copper Core', substanceMassUg: 19900000 },
          { casNumber: '68937-41-7', substanceName: 'PIP (3:1)', substanceMassUg: 100000 }, // 5,000 ppm US TSCA 6(h) PBT prohibited!
        ],
      },
    ],
    signatoryName: 'Sarah Jenkins',
    safeUseInstructions: 'Contains TSCA Section 6(h) PIP (3:1) flame retardant — reformulation pending.',
    scipMaterialCategory: 'Polymer > PVC',
    lintSummary: { passed: false, issueCount: 1, warningCount: 0, issues: [{ code: 'TSCA_PBT_PROHIBITED', message: 'PIP (3:1) prohibited under US EPA TSCA Section 6(h)' }], warnings: [] },
    status: 'CERTIFIED',
    submittedVia: 'INTERNAL_STUDIO',
    createdBy: 'mateng@reachforge.local',
    createdByIdentity: 'usr_mateng',
    createdAt: '2026-01-17T09:00:00.000Z',
    certifiedBy: 'director@reachforge.local',
    certifiedAt: '2026-01-17T09:30:00.000Z',
  };
  fmd3.certificate = signCertificate(state, 'RFFM1', {
    declarationId: fmd3.id,
    supplierId: fmd3.supplierId,
    partNumber: fmd3.partNumber,
    reportingYear: 2026,
    ipcClass: 'CLASS_D',
    certifiedBy: fmd3.certifiedBy,
  });

  state.declarations.push(fmd1, fmd2, fmd3);

  // 6. Seed Lab Report & Vault Document (with 7-yr statutory hold)
  const vdoc = storeVaultDocument(state, sysActor, {
    id: 'vdoc_tuv_brass',
    supplierId: 'sup_eu_nordic',
    productId: 'prod_eu_gw',
    regionCode: 'EU',
    declarationId: 'fmd_brass_6c',
    docType: 'ISO17025_LAB_REPORT',
    title: 'TÜV Rheinland IEC 62321-5 ICP-MS Report — CONN-BRASS-6C',
    content: JSON.stringify({
      lab: 'TÜV Rheinland ISO/IEC 17025',
      partNumber: 'CONN-BRASS-6C',
      method: 'IEC 62321-5 ICP-MS',
      measuredPbPpm: 29850,
      measuredCdPpm: 0,
      exemptionVerified: 'RoHS Annex III 6(c)',
    }),
    legalHold: true,
    legalHoldReason: 'EU REACH Art. 36 / RoHS 3 10-Year Technical File Legal Hold',
  });

  state.labReports.push({
    id: 'lab_tuv_001',
    supplierId: 'sup_eu_nordic',
    partNumber: 'CONN-BRASS-6C',
    regionCode: 'EU',
    labName: 'TÜV Rheinland ISO/IEC 17025',
    accreditationNumber: 'DAkkS-D-PL-11120',
    testMethod: 'IEC 62321-5 ICP-MS',
    testedAt: '2026-01-15T12:00:00.000Z',
    expiresAt: '2027-01-15T12:00:00.000Z',
    passed: true,
    vaultDocId: vdoc.id,
    createdBy: 'system@reachforge.local',
    createdAt: '2026-01-16T08:00:00.000Z',
  });

  // 7. Seed Portal Invite for Supplier Chemical Portal (salted scrypt PIN)
  state.portalInvites.push({
    id: 'pinv_nordic_eu',
    supplierId: 'sup_eu_nordic',
    supplierCode: 'SUP-NORDIC-EU',
    supplierName: 'Nordic Precision Connectors GmbH',
    regionCode: 'EU',
    inviteCode: 'RF-NORDIC-2026',
    pinHash: hashPin('892026'),
    active: true,
    requestedParts: ['CONN-BRASS-6C', 'PCB-SAC305-MAIN'],
    createdBy: 'system@reachforge.local',
    createdAt: '2026-01-16T08:30:00.000Z',
  });

  appendAudit(state, {
    action: 'system.seeded',
    actor: sysActor,
    details: { substances: state.substances.length, products: state.products.length, suppliers: state.suppliers.length },
  });

  return state;
}

module.exports = { createInitialState };
