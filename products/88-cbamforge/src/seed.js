'use strict';

const crypto = require('node:crypto');
const { ensureSigningKeys, appendAudit } = require('./security');
const { ensureVaultState, storeVaultDocument } = require('./vault-engine');
const {
  createImporter,
  createInstallation,
  certifyInstallation,
  recordShipment,
  purchaseCertificates,
} = require('./declaration-engine');
const { createPortalInvite } = require('./governance-engine');

function createInitialState() {
  const state = {
    version: '1.0.0',
    createdAt: new Date().toISOString(),
    portalSecret: crypto.randomBytes(32).toString('hex'),
    marketConfig: {
      weeklyEuEtsPriceEurCents: 7500, // EUR 75.00 per tCO2e EU ETS auction average
      updatedAt: new Date().toISOString(),
    },
    governance: {
      auditFreezeActive: false,
      auditFreezeReason: null,
      auditFreezeUpdatedAt: null,
      auditFreezeUpdatedBy: null,
    },
    apiKeys: [
      { id: 'usr_admin', name: 'Hannah Weber (Admin)', email: 'admin@cbamforge.local', role: 'ADMIN', key: 'cb_admin_key', memberStates: [], active: true },
      { id: 'usr_cfo', name: 'Marcus Lindner (Trade CFO)', email: 'cfo@cbamforge.local', role: 'TRADE_CFO', key: 'cb_cfo_key', memberStates: [], active: true },
      { id: 'usr_mgr', name: 'Elena Novak (CBAM Compliance Mgr)', email: 'mgr@cbamforge.local', role: 'CBAM_COMPLIANCE_MGR', key: 'cb_mgr_key', memberStates: [], active: true },
      { id: 'usr_customs', name: 'Lukas Meyer (Customs Specialist)', email: 'customs@cbamforge.local', role: 'CUSTOMS_SPECIALIST', key: 'cb_customs_key', memberStates: [], active: true },
      { id: 'usr_de_mgr', name: 'Stefan Richter (DE Member State Mgr)', email: 'de@cbamforge.local', role: 'EU_MEMBER_STATE_MGR', key: 'cb_de_key', memberStates: ['DE'], active: true },
      { id: 'usr_auditor', name: 'Claire Dubois (Accredited Verifier)', email: 'verifier@cbamforge.local', role: 'VERIFIER_AUDITOR', key: 'cb_auditor_key', memberStates: [], active: true },
    ],
    importers: [],
    installations: [],
    shipments: [],
    certificateTransactions: [],
    declarations: [],
    journalEntries: [],
    waivers: [],
    radarRuns: [],
    portalInvites: [],
    revokedPortalJtis: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensureVaultState(state);

  const customsActor = state.apiKeys[3];
  const cfoActor = state.apiKeys[1];
  const adminActor = state.apiKeys[0];

  // 1. Importers across DE & NL
  const impDe = createImporter(
    state,
    {
      eori: 'DE8123456789012',
      legalName: 'RheinMetall Werk GmbH',
      memberState: 'DE',
      regime: 'EU_CBAM',
      cbamAccountNumber: 'CBAM-DE-440912',
      authorizedDeclarantStatus: 'ACTIVE',
      reportingYear: 2026,
    },
    cfoActor
  );

  const impNl = createImporter(
    state,
    {
      eori: 'NL8543210987654',
      legalName: 'Rotterdam AgriChem B.V.',
      memberState: 'NL',
      regime: 'EU_CBAM',
      cbamAccountNumber: 'CBAM-NL-772104',
      authorizedDeclarantStatus: 'ACTIVE',
      reportingYear: 2026,
    },
    cfoActor
  );

  const impDeSmall = createImporter(
    state,
    {
      eori: 'DE9988776655443',
      legalName: 'Bavaria MicroFasteners GmbH',
      memberState: 'DE',
      regime: 'EU_CBAM',
      cbamAccountNumber: 'CBAM-DE-112098',
      authorizedDeclarantStatus: 'ACTIVE',
      reportingYear: 2026,
    },
    cfoActor
  );

  // 2. Non-EU Installations
  const instVnSteel = createInstallation(
    state,
    {
      operatorCode: 'VN-STEEL-HP-01',
      name: 'Dung Quat EAF Steel Complex JSC',
      country: 'VN',
      memberStateScope: 'DE',
      primaryCnCode: '72081000',
      directSeeGPerKg: 1720, // 1.720 tCO2e/t EAF steel
      indirectSeeGPerKg: 240,
      precursors: [],
      accreditedVerifierId: 'TUV-RHEINLAND-EU-042',
    },
    customsActor
  );
  certifyInstallation(state, instVnSteel.id, { accreditedVerifierId: 'TUV-RHEINLAND-EU-042' }, cfoActor);

  const instInAlu = createInstallation(
    state,
    {
      operatorCode: 'IN-ALU-OD-07',
      name: 'Odisha Precision Aluminium Smelter Ltd',
      country: 'IN',
      memberStateScope: 'DE',
      primaryCnCode: '76042100',
      directSeeGPerKg: 1850,
      indirectSeeGPerKg: 4200,
      precursors: [],
      accreditedVerifierId: 'DNV-EU-CBAM-019',
    },
    customsActor
  );
  certifyInstallation(state, instInAlu.id, { accreditedVerifierId: 'DNV-EU-CBAM-019' }, cfoActor);

  const instTrFert = createInstallation(
    state,
    {
      operatorCode: 'TR-FERT-IZ-03',
      name: 'Izmir Nitrogen Fertilizers A.S.',
      country: 'TR',
      memberStateScope: 'NL',
      primaryCnCode: '31021010',
      directSeeGPerKg: 1920,
      indirectSeeGPerKg: 210,
      precursors: [],
      accreditedVerifierId: 'SGS-EU-VER-088',
    },
    customsActor
  );

  const instChAlu = createInstallation(
    state,
    {
      operatorCode: 'CH-HYDRO-ALU-09',
      name: 'Valais Hydro-Aluminium AG',
      country: 'CH',
      memberStateScope: 'DE',
      primaryCnCode: '76011000',
      directSeeGPerKg: 1410,
      indirectSeeGPerKg: 40,
      precursors: [],
      accreditedVerifierId: 'SQS-CH-001',
    },
    customsActor
  );
  certifyInstallation(state, instChAlu.id, { accreditedVerifierId: 'SQS-CH-001' }, cfoActor);

  // 3. Seeded Shipments
  // RheinMetall DE: 200t VN HRC steel (200,000 kg) -> Gross SEE 1720 - FreeAlloc(1328*97.5%=1294) = 426 g/kg -> 85.2 tCO2e -> 86 certs
  recordShipment(
    state,
    {
      importerId: impDe.id,
      installationId: instVnSteel.id,
      customsMrn: '26DE00019283746501',
      importDate: '2026-02-14',
      reportingYear: 2026,
      quarter: 'Q1',
      cnCode: '72081000',
      originCountry: 'VN',
      reportingMethod: 'ACTUAL_VERIFIED',
      massKg: 200000,
    },
    customsActor
  );

  // RheinMetall DE: 40t Swiss Hydro-Aluminium -> Annex III Exempt (0 certs)
  recordShipment(
    state,
    {
      importerId: impDe.id,
      installationId: instChAlu.id,
      customsMrn: '26DE00019283746502',
      importDate: '2026-03-02',
      reportingYear: 2026,
      quarter: 'Q1',
      cnCode: '76011000',
      originCountry: 'CH',
      reportingMethod: 'ACTUAL_VERIFIED',
      massKg: 40000,
    },
    customsActor
  );

  // Purchase 90 certificates for RheinMetall DE -> PASSES 80% holding rule (>= 69 certs)
  purchaseCertificates(
    state,
    {
      importerId: impDe.id,
      quantity: 90,
      unitPriceEurCents: 7500,
      registryRef: 'EU-CBAM-BUY-2026-Q1-DE01',
    },
    cfoActor
  );

  // Rotterdam AgriChem NL: 250t Chinese Steel Fasteners using DEFAULT_VALUE (+10% markup in 2026)
  // Holds only 10 certs -> BLOCKED by Art. 22(2) 80% holding rule!
  recordShipment(
    state,
    {
      importerId: impNl.id,
      customsMrn: '26NL00088112233401',
      importDate: '2026-02-22',
      reportingYear: 2026,
      quarter: 'Q1',
      cnCode: '73181595',
      originCountry: 'CN',
      reportingMethod: 'DEFAULT_VALUE',
      massKg: 250000,
      foreignCarbonPriceEurCentsPerTonne: 1200,
      proofOfPaymentVerified: true,
    },
    customsActor
  );

  purchaseCertificates(
    state,
    {
      importerId: impNl.id,
      quantity: 10,
      unitPriceEurCents: 7500,
      registryRef: 'EU-CBAM-BUY-2026-Q1-NL01',
    },
    cfoActor
  );

  // Bavaria MicroFasteners DE: 28t (28,000 kg <= 50,000 kg) -> EXEMPT_DE_MINIMIS!
  recordShipment(
    state,
    {
      importerId: impDeSmall.id,
      installationId: instVnSteel.id,
      customsMrn: '26DE00099110022301',
      importDate: '2026-03-10',
      reportingYear: 2026,
      quarter: 'Q1',
      cnCode: '73181595',
      originCountry: 'VN',
      reportingMethod: 'ACTUAL_VERIFIED',
      massKg: 28000,
      directSeeGPerKg: 1800,
    },
    customsActor
  );

  // 4. Seeded Vault Evidence Record (7-Year EU CBAM Art. 6)
  storeVaultDocument(
    state,
    {
      installationId: instVnSteel.id,
      importerId: impDe.id,
      memberState: 'DE',
      docType: 'ACCREDITED_VERIFIER_REPORT',
      title: 'TUV Rheinland 2026 EU CBAM Verification Opinion - Dung Quat EAF Steel',
      content: JSON.stringify({
        verifier: 'TUV-RHEINLAND-EU-042',
        installation: instVnSteel.operatorCode,
        verifiedDirectSeeGPerKg: 1720,
        opinion: 'REASONABLE_ASSURANCE_UNQUALIFIED',
      }),
      retentionYears: 7,
      legalHold: false,
    },
    cfoActor
  );

  // 5. Demo Non-EU Supplier Portal Invite (PIN: 618492)
  createPortalInvite(
    state,
    {
      id: 'inv_demo_inst_vn',
      installationId: instVnSteel.id,
      contactEmail: 'cbam-desk@dungquat-steel.vn',
      pin: '618492',
    },
    adminActor
  );

  // Extra invite for Turkey installation (to test cross-installation anti-IDOR!)
  createPortalInvite(
    state,
    {
      id: 'inv_demo_inst_tr',
      installationId: instTrFert.id,
      contactEmail: 'compliance@izmir-fert.tr',
      pin: '839104',
    },
    adminActor
  );

  appendAudit(state, adminActor, 'SEED_INITIALIZED', 'SYSTEM', 'cbamforge', {
    importers: state.importers.length,
    installations: state.installations.length,
    shipments: state.shipments.length,
  });

  return state;
}

module.exports = { createInitialState };
