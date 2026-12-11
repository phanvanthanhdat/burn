'use strict';

const { ensureSigningKeys, hashPin, appendAudit } = require('./security');
const { ensureVaultState, storeVaultDocument } = require('./vault-engine');
const {
  createProject,
  registerSubcontract,
  issuePreliminaryNotice,
  certifyPreliminaryNotice,
  submitPayApplication,
  submitLienWaiver,
  approveLienWaiver,
} = require('./billing-engine');
const { recordLienClaim } = require('./draw-engine');

function createInitialState() {
  const state = {
    version: '1.0.0',
    createdAt: new Date().toISOString(),
    apiKeys: [
      { id: 'key_admin', key: 'lf_admin_key', name: 'Workspace Admin', email: 'admin@apexbuilders.io', role: 'ADMIN', stateScope: 'ALL' },
      { id: 'key_cfo', key: 'lf_cfo_key', name: 'Elena Vance (CFO)', email: 'cfo@apexbuilders.io', role: 'CONSTRUCTION_CFO', stateScope: 'ALL' },
      { id: 'key_legal', key: 'lf_legal_key', name: 'Marcus Hale (General Counsel)', email: 'counsel@apexbuilders.io', role: 'LEGAL_COUNSEL', stateScope: 'ALL' },
      { id: 'key_ctrl', key: 'lf_controller_key', name: 'Devon Brooks (Project Controller)', email: 'controller@apexbuilders.io', role: 'PROJECT_CONTROLLER', stateScope: 'ALL' },
      { id: 'key_ca_mgr', key: 'lf_ca_mgr_key', name: 'Chloe Lin (CA Compliance Mgr)', email: 'ca-ops@apexbuilders.io', role: 'STATE_COMPLIANCE_MGR', stateScope: 'CA' },
      { id: 'key_auditor', key: 'lf_auditor_key', name: 'Title & Lender Auditor', email: 'auditor@firsttitle.io', role: 'AUDITOR', stateScope: 'ALL' },
    ],
    projects: [],
    subcontracts: [],
    notices: [],
    payApps: [],
    waivers: [],
    draws: [],
    lienClaims: [],
    exceptions: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    radarHistory: [],
    governance: {
      auditFreezeActive: false,
      freezeReason: null,
      lastRadarRunAt: null,
      lastRadarSweep: null,
    },
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensureVaultState(state);

  const ctrl = state.apiKeys[3];
  const legal = state.apiKeys[2];
  const cfo = state.apiKeys[1];

  // 1. California Commercial Project (Tier-1 + Tier-2 cascade showcase)
  const prjCa = createProject(state, ctrl, {
    id: 'prj_ca_tower',
    projectCode: 'PRJ-CA-2026-01',
    name: 'Bayfront Innovation Tower',
    stateCode: 'CA',
    ownerName: 'Bayfront Commercial Holdings LLC',
    lenderName: 'Pacific Construction Bank N.A.',
    generalContractor: 'Apex General Contractors Inc.',
    siteAddress: '450 Embarcadero West, San Francisco, CA 94105',
    contractSumCents: '1200000000',
    defaultRetainageBps: 1000,
    startDate: '2026-09-01',
  });

  const subCaElec = registerSubcontract(state, ctrl, {
    id: 'sub_ca_elec',
    projectId: prjCa.id,
    subcontractCode: 'SC-CA-001',
    vendorName: 'Pacific Coast Electrical Corp.',
    vendorEmail: 'billing@pcelectrical.example',
    tradeScope: 'Division 26 — High-Voltage Electrical',
    role: 'TIER1_SUB',
    contractSumCents: '200000000',
    approvedChangeOrdersCents: '10000000',
    retainageBps: 1000,
    firstFurnishingDate: '2026-09-15',
  });

  const subCaSwitchgear = registerSubcontract(state, ctrl, {
    id: 'sub_ca_switchgear',
    projectId: prjCa.id,
    subcontractCode: 'SC-CA-001-T2',
    vendorName: 'Golden Gate Switchgear Supply Inc.',
    vendorEmail: 'ar@ggswitchgear.example',
    tradeScope: 'Main Distribution Switchgear (Tier-2 Supplier)',
    role: 'SUPPLIER',
    parentSubcontractId: subCaElec.id,
    contractSumCents: '50000000',
    approvedChangeOrdersCents: '0',
    retainageBps: 1000,
    firstFurnishingDate: '2026-09-20',
  });

  // Certified timely CA 20-Day Preliminary Notice for Tier-1
  const ntoCa = issuePreliminaryNotice(state, ctrl, {
    id: 'nto_demo_ca_t1',
    subcontractId: subCaElec.id,
    deliveryMethod: 'CERTIFIED_MAIL_RRR',
    trackingNumber: 'USPS-941481189956100001',
    servedDate: '2026-09-28',
    estimatedValueCents: '200000000',
  });
  certifyPreliminaryNotice(state, legal, ntoCa.id);

  // Draw #1 AIA G702 Pay Apps for Tier-1 & Tier-2
  const paCaT1 = submitPayApplication(state, ctrl, {
    id: 'pa_demo_ca_t1_d1',
    subcontractId: subCaElec.id,
    drawNumber: 1,
    throughDate: '2026-10-31',
    workCompletedPrevCents: '0',
    workCompletedThisPeriodCents: '40000000',
    storedMaterialsCents: '0',
  });

  submitPayApplication(state, ctrl, {
    id: 'pa_demo_ca_t2_d1',
    subcontractId: subCaSwitchgear.id,
    drawNumber: 1,
    throughDate: '2026-10-31',
    workCompletedPrevCents: '0',
    workCompletedThisPeriodCents: '10000000',
    storedMaterialsCents: '0',
  });

  // Tier-1 has an approved Conditional Progress waiver, Tier-2 still pending (demonstrates lower-tier cascade block!)
  const wvCaT1 = submitLienWaiver(state, ctrl, {
    id: 'wv_demo_ca_t1_d1',
    payAppId: paCaT1.id,
    waiverType: 'CONDITIONAL_PROGRESS',
    formCode: 'CA_8132_COND_PROG',
    waiverAmountCents: paCaT1.currentPaymentDueCents,
    signerName: 'Robert Chen',
    signerTitle: 'VP Finance, Pacific Coast Electrical Corp.',
  });
  approveLienWaiver(state, cfo, wvCaT1.id);

  // 2. Texas Logistics Hub (Overdue NTO + Active Recorded Mechanics Lien)
  const prjTx = createProject(state, ctrl, {
    id: 'prj_tx_hub',
    projectCode: 'PRJ-TX-2026-02',
    name: 'DFW Automated Cold-Chain Hub',
    stateCode: 'TX',
    ownerName: 'Lone Star Industrial REIT',
    lenderName: 'Texas Commercial Capital Bank',
    generalContractor: 'Apex General Contractors Inc.',
    siteAddress: '8800 Alliance Gateway, Fort Worth, TX 76177',
    contractSumCents: '850000000',
    defaultRetainageBps: 1000,
    startDate: '2026-06-01',
  });

  const subTxSteel = registerSubcontract(state, ctrl, {
    id: 'sub_tx_steel',
    projectId: prjTx.id,
    subcontractCode: 'SC-TX-001',
    vendorName: 'Lone Star Structural Steel LLC',
    vendorEmail: 'claims@lonestarsteel.example',
    tradeScope: 'Division 05 — Structural Steel Erection',
    role: 'TIER1_SUB',
    contractSumCents: '150000000',
    approvedChangeOrdersCents: '0',
    retainageBps: 1000,
    firstFurnishingDate: '2026-06-15',
  });

  submitPayApplication(state, ctrl, {
    id: 'pa_demo_tx_d1',
    subcontractId: subTxSteel.id,
    drawNumber: 1,
    throughDate: '2026-10-31',
    workCompletedPrevCents: '0',
    workCompletedThisPeriodCents: '30000000',
    storedMaterialsCents: '0',
  });

  recordLienClaim(state, legal, {
    id: 'lnc_demo_tx',
    projectId: prjTx.id,
    subcontractId: subTxSteel.id,
    claimantName: 'Brazos Bolt & Fastener Supply',
    instrumentNumber: 'TARRANT-2026-0094821',
    claimType: 'MECHANICS_LIEN',
    claimAmountCents: '12500000',
    recordedDate: '2026-11-10',
  });

  // 3. Illinois Medical Pavilion (770 ILCS 60/5 Sworn Statement Mandatory)
  createProject(state, ctrl, {
    id: 'prj_il_med',
    projectCode: 'PRJ-IL-2026-03',
    name: 'Lakeshore Outpatient Surgical Pavilion',
    stateCode: 'IL',
    ownerName: 'Midwest Health Properties Inc.',
    lenderName: 'Great Lakes Construction Finance',
    generalContractor: 'Apex General Contractors Inc.',
    siteAddress: '1200 N Lake Shore Dr, Chicago, IL 60610',
    contractSumCents: '600000000',
    defaultRetainageBps: 1000,
    startDate: '2026-10-01',
  });

  // Seeded Vault Document with 7-year legal hold
  storeVaultDocument(state, legal, {
    id: 'vdoc_demo_sworn',
    projectId: prjCa.id,
    stateCode: 'CA',
    subcontractId: subCaElec.id,
    docType: 'SWORN_STATEMENT',
    title: 'Bayfront Tower — Sworn Contractor Statement & CA Prelim Notice Proof',
    content: JSON.stringify({
      projectCode: 'PRJ-CA-2026-01',
      certifiedMailTracking: 'USPS-941481189956100001',
      subcontractor: 'Pacific Coast Electrical Corp.',
      statute: 'Cal. Civ. Code § 8200',
    }),
    legalHold: true,
    legalHoldReason: '7-Year California Title Insurance & Construction Escrow Statutory Hold',
  });

  // Seeded Zero-Leakage Subcontractor Portal Invites
  state.portalInvites.push(
    {
      id: 'inv_demo_sub_ca',
      projectId: prjCa.id,
      subcontractId: subCaElec.id,
      vendorName: subCaElec.vendorName,
      stateCode: 'CA',
      pinHash: hashPin('618429'),
      active: true,
      createdBy: ctrl.email,
      createdAt: new Date().toISOString(),
    },
    {
      id: 'inv_demo_sub_t2',
      projectId: prjCa.id,
      subcontractId: subCaSwitchgear.id,
      vendorName: subCaSwitchgear.vendorName,
      stateCode: 'CA',
      pinHash: hashPin('729510'),
      active: true,
      createdBy: ctrl.email,
      createdAt: new Date().toISOString(),
    }
  );

  appendAudit(state, {
    action: 'system.seeded',
    actor: { id: 'system', email: 'system@lienforge.local', role: 'SYSTEM' },
    targetId: 'seed_v1',
    details: { projects: state.projects.length, subcontracts: state.subcontracts.length },
  });

  return state;
}

module.exports = { createInitialState };
