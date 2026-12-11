'use strict';

const { ensureSigningKeys, hashPin, appendAudit } = require('./security');
const { createPolicy, registerSerial } = require('./policy-engine');
const { submitClaim, inspectClaim, certifyClaim, createVendorRecovery, certifyVendorRecovery } = require('./rma-engine');
const { prepareReservePeriod, certifyAndLockReservePeriod } = require('./reserve-engine');
const { storeVaultDocument } = require('./vault-engine');

function createInitialState() {
  const state = {
    product: 'WarrantyForge',
    version: '1.0.0',
    workspaceName: 'Kinetix Industrial Hardware Inc.',
    createdAt: new Date().toISOString(),
    apiKeys: {
      wf_admin_key: { id: 'usr_admin', name: 'Elena Vance (Admin)', email: 'admin@kinetix.io', role: 'ADMIN', regionScope: 'GLOBAL' },
      wf_director_key: { id: 'usr_director', name: 'Marcus Thorne (Warranty Director)', email: 'director@kinetix.io', role: 'WARRANTY_DIRECTOR', regionScope: 'GLOBAL' },
      wf_controller_key: { id: 'usr_controller', name: 'Hannah Lin (Finance Controller)', email: 'controller@kinetix.io', role: 'FINANCE_CONTROLLER', regionScope: 'GLOBAL' },
      wf_engineer_key: { id: 'usr_engineer', name: 'Devon Brooks (RMA Engineer)', email: 'rma@kinetix.io', role: 'RMA_ENGINEER', regionScope: 'GLOBAL' },
      wf_emea_mgr_key: { id: 'usr_emea_mgr', name: 'Lukas Weber (EMEA Service Mgr)', email: 'emea@kinetix.io', role: 'REGIONAL_SERVICE_MGR', regionScope: 'EMEA' },
      wf_auditor_key: { id: 'usr_auditor', name: 'Priya Patel (External CPA Auditor)', email: 'auditor@big4cpa.com', role: 'AUDITOR', regionScope: 'GLOBAL' },
    },
    customers: [
      {
        id: 'cust_apex_na',
        name: 'Apex Robotics Corp',
        country: 'US',
        region: 'NA',
        contactEmail: 'ops@apexrobotics.example',
        tier: 'ENTERPRISE_OEM',
        createdAt: '2026-01-10T09:00:00.000Z',
      },
      {
        id: 'cust_nordgrid_emea',
        name: 'NordGrid Energy GmbH',
        country: 'DE',
        region: 'EMEA',
        contactEmail: 'service@nordgrid.example',
        tier: 'ENTERPRISE_OEM',
        createdAt: '2026-01-15T10:30:00.000Z',
      },
      {
        id: 'cust_sakura_apac',
        name: 'Sakura Precision Labs KK',
        country: 'JP',
        region: 'APAC',
        contactEmail: 'rma@sakuralabs.example',
        tier: 'DISTRIBUTOR',
        createdAt: '2026-02-01T08:00:00.000Z',
      },
    ],
    policies: [],
    serials: [],
    claims: [],
    vendorRecoveries: [],
    reservePeriods: [],
    waivers: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    governance: {
      defaultOpeningReserveCents: 2500000,
      globalFreeze: { active: false, reason: '', updatedBy: 'system', updatedAt: null },
      lastRadarRunAt: null,
      latestPosture: null,
    },
    auditLog: [],
    security: {},
  };

  ensureSigningKeys(state);

  const admin = state.apiKeys.wf_admin_key;
  const director = state.apiKeys.wf_director_key;
  const controller = state.apiKeys.wf_controller_key;
  const engineer = state.apiKeys.wf_engineer_key;

  // 1. Policies (ASC 460 Assurance + ASC 606 Extended Service)
  createPolicy(state, director, {
    id: 'pol_edge_gw',
    name: 'EdgeGate Pro 24-Month Hardware Assurance',
    skuPrefix: 'EGW',
    accountingType: 'STANDARD_ASSURANCE',
    consumerProduct: false,
    durationMonths: 24,
    graceDays: 14,
    coveredRegions: ['GLOBAL'],
    transferable: true,
    prorated: false,
    deductibleCents: 5000,
    maxClaimsPerSerial: 3,
    highValueThresholdCents: 50000,
    expectedFailureRateBps: 320,
    expectedClaimCostCents: 45000,
    supplierRecoveryBps: 6500,
    ntfFeeCents: 7500,
    epidemicThresholdBps: 800,
    termsText: 'Covers factory workmanship and hardware defects for 24 months from purchase date.',
    publishImmediately: true,
  });

  createPolicy(state, director, {
    id: 'pol_ind_sensor',
    name: 'GridSense 36-Month Industrial Assurance',
    skuPrefix: 'GSN',
    accountingType: 'STANDARD_ASSURANCE',
    consumerProduct: true,
    durationMonths: 36,
    graceDays: 14,
    coveredRegions: ['NA', 'EMEA', 'APAC'],
    transferable: false,
    prorated: false,
    deductibleCents: 0,
    maxClaimsPerSerial: 2,
    highValueThresholdCents: 60000,
    expectedFailureRateBps: 450,
    expectedClaimCostCents: 80000,
    supplierRecoveryBps: 7000,
    ntfFeeCents: 9500,
    epidemicThresholdBps: 800,
    termsText: '36-month full replacement assurance compliant with EU Directive 2019/771 and Magnuson-Moss.',
    publishImmediately: true,
  });

  createPolicy(state, director, {
    id: 'pol_ext_care',
    name: 'KinetixCare+ 24-Month Extended Service Plan (ASC 606)',
    skuPrefix: 'EXT',
    accountingType: 'EXTENDED_SERVICE',
    consumerProduct: false,
    durationMonths: 24,
    graceDays: 7,
    coveredRegions: ['GLOBAL'],
    transferable: true,
    prorated: false,
    deductibleCents: 2500,
    maxClaimsPerSerial: 4,
    highValueThresholdCents: 75000,
    expectedFailureRateBps: 250,
    expectedClaimCostCents: 40000,
    supplierRecoveryBps: 0,
    ntfFeeCents: 5000,
    epidemicThresholdBps: 1000,
    termsText: 'Extended service contract providing advance replacement and bench support beyond base warranty.',
    publishImmediately: true,
  });

  // 2. Serialized Hardware Units across 3 Lots
  // Prior period Q2 units (for Q2 locked reserve roll-forward)
  for (let i = 1; i <= 3; i++) {
    registerSerial(state, engineer, {
      serialNumber: `SN-A1-000${i}`,
      sku: 'EGW-400',
      productName: 'EdgeGate Pro 400 Gateway',
      lotCode: 'LOT-2026-A1',
      supplierId: 'sup_shenzhen_pcb',
      supplierName: 'Vortex PCB Assemblies Ltd',
      policyId: 'pol_edge_gw',
      customerId: i === 2 ? 'cust_nordgrid_emea' : 'cust_apex_na',
      country: i === 2 ? 'DE' : 'US',
      salePriceCents: 185000,
      shippedAt: '2026-05-10T08:00:00.000Z',
      purchasedAt: '2026-05-15T08:00:00.000Z',
      periodKey: '2026-Q2',
    });
  }

  // Q3 units — LOT-2026-B2 (industrial sensor lot with capacitor defect cluster)
  for (let i = 1; i <= 5; i++) {
    registerSerial(state, engineer, {
      serialNumber: `SN-B2-000${i}`,
      sku: 'GSN-900',
      productName: 'GridSense 900 Power Analyzer',
      lotCode: 'LOT-2026-B2',
      supplierId: 'sup_captech_oem',
      supplierName: 'CapTech Solid-State OEM',
      policyId: 'pol_ind_sensor',
      extendedPolicyId: i === 1 ? 'pol_ext_care' : null,
      extendedPriceCents: i === 1 ? 36000 : 0,
      customerId: i <= 3 ? 'cust_nordgrid_emea' : 'cust_sakura_apac',
      country: i <= 3 ? 'DE' : 'JP',
      salePriceCents: 320000,
      shippedAt: '2026-07-12T08:00:00.000Z',
      purchasedAt: '2026-07-18T08:00:00.000Z',
      periodKey: '2026-Q3',
    });
  }

  // Q3 healthy EdgeGate units + 1 expired legacy unit (LOT-2025-Z9)
  registerSerial(state, engineer, {
    serialNumber: 'SN-A1-0004',
    sku: 'EGW-400',
    productName: 'EdgeGate Pro 400 Gateway',
    lotCode: 'LOT-2026-A1',
    supplierId: 'sup_shenzhen_pcb',
    supplierName: 'Vortex PCB Assemblies Ltd',
    policyId: 'pol_edge_gw',
    extendedPolicyId: 'pol_ext_care',
    extendedPriceCents: 24000,
    customerId: 'cust_apex_na',
    country: 'US',
    salePriceCents: 185000,
    shippedAt: '2026-07-20T08:00:00.000Z',
    purchasedAt: '2026-07-22T08:00:00.000Z',
    periodKey: '2026-Q3',
  });

  registerSerial(state, engineer, {
    serialNumber: 'SN-Z9-EXPIRED',
    sku: 'EGW-200',
    productName: 'EdgeGate Legacy 200',
    lotCode: 'LOT-2025-Z9',
    supplierId: 'sup_shenzhen_pcb',
    supplierName: 'Vortex PCB Assemblies Ltd',
    policyId: 'pol_edge_gw',
    customerId: 'cust_apex_na',
    country: 'US',
    salePriceCents: 120000,
    shippedAt: '2023-03-01T08:00:00.000Z',
    purchasedAt: '2023-03-10T08:00:00.000Z',
    periodKey: '2023-Q1',
  });

  // Close & certify prior Q2 period cleanly so Q3 rolls forward from a certified opening reserve
  prepareReservePeriod(state, controller, '2026-Q2', { openingReserveCents: 2400000 });
  certifyAndLockReservePeriod(state, director, '2026-Q2', { notes: 'Q2 2026 Closed & Audited Baseline' });

  // 3. Seed realistic Q3 RMA Claims
  // Claim 1: Certified supplier component defect on SN-B2-0001 + certified WFVR1 vendor recovery
  const c1 = submitClaim(state, engineer, {
    id: 'rma_demo_certified',
    serialNumber: 'SN-B2-0001',
    customerId: 'cust_nordgrid_emea',
    claimDate: '2026-08-10T10:00:00.000Z',
    claimCountry: 'DE',
    periodKey: '2026-Q3',
    failureCode: 'CAPACITOR_BLOWOUT',
    symptomDescription: 'DC bus capacitor shorted during 24h grid load burn-in',
    invoiceNumber: 'INV-NG-2026-001',
    estimatedCostCents: 78000,
  });
  inspectClaim(state, engineer, c1.id, {
    rootCause: 'SUPPLIER_COMPONENT_DEFECT',
    defectiveComponentSku: 'CAP-450V-B2',
    diagnosticNotes: 'Confirmed ESR breakdown on CapTech lot B2 electrolytic bank',
    partsCostCents: 52000,
    laborCostCents: 18000,
    shippingCostCents: 8000,
    disposition: 'REPLACE',
  });
  certifyClaim(state, director, c1.id, { notes: 'Approved replacement & supplier chargeback eligible' });

  const vrec = createVendorRecovery(state, engineer, {
    id: 'vrec_demo_captech',
    claimIds: [c1.id],
    periodKey: '2026-Q3',
  });
  certifyVendorRecovery(state, controller, vrec.id);

  // Claim 2: High-value inspected claim on SN-B2-0002 (causes LOT-2026-B2 to hit 2/5 = 40% -> CRITICAL_EPIDEMIC!)
  const c2 = submitClaim(state, engineer, {
    id: 'rma_demo_highval',
    serialNumber: 'SN-B2-0002',
    customerId: 'cust_nordgrid_emea',
    claimDate: '2026-08-18T11:30:00.000Z',
    claimCountry: 'DE',
    periodKey: '2026-Q3',
    failureCode: 'CAPACITOR_BLOWOUT',
    symptomDescription: 'Power rail collapsed under nominal 60% load',
    invoiceNumber: 'INV-NG-2026-002',
    estimatedCostCents: 82000,
  });
  inspectClaim(state, engineer, c2.id, {
    rootCause: 'SUPPLIER_COMPONENT_DEFECT',
    defectiveComponentSku: 'CAP-450V-B2',
    diagnosticNotes: 'Identical capacitor failure to SN-B2-0001; pending Dual-Control certification',
    partsCostCents: 56000,
    laborCostCents: 18000,
    shippingCostCents: 8000,
    disposition: 'REPLACE',
  });

  // Claim 3: No-Trouble-Found (NTF) bench inspection on SN-A1-0001
  const c3 = submitClaim(state, engineer, {
    id: 'rma_demo_ntf',
    serialNumber: 'SN-A1-0001',
    customerId: 'cust_apex_na',
    claimDate: '2026-08-22T14:00:00.000Z',
    claimCountry: 'US',
    periodKey: '2026-Q3',
    failureCode: 'NO_POWER',
    symptomDescription: 'Customer reported unit unresponsive; external PoE injector misconfigured',
    invoiceNumber: 'INV-APX-2026-101',
    estimatedCostCents: 35000,
  });
  inspectClaim(state, engineer, c3.id, {
    rootCause: 'NO_TROUBLE_FOUND',
    ntfFound: true,
    diagnosticNotes: 'Passed 48h thermal & PoE soak test without fault; returning unit to customer',
    partsCostCents: 0,
    laborCostCents: 7500,
    shippingCostCents: 2500,
    disposition: 'NTF_RETURN',
  });

  // 4. Prepare active 2026-Q3 ASC 460 Reserve Period
  prepareReservePeriod(state, controller, '2026-Q3');

  // 5. Seed encrypted Proof-of-Purchase Vault Document (7-year legal hold)
  storeVaultDocument(state, director, {
    id: 'vdoc_demo_pop',
    customerId: 'cust_nordgrid_emea',
    claimId: c1.id,
    serialNumber: 'SN-B2-0001',
    docType: 'PROOF_OF_PURCHASE',
    title: 'NordGrid Energy PO #INV-NG-2026-001 & Bench Failure X-Ray Log',
    content: JSON.stringify({
      invoiceNumber: 'INV-NG-2026-001',
      buyer: 'NordGrid Energy GmbH',
      serialNumber: 'SN-B2-0001',
      amountUsd: 3200,
      benchResult: 'CapTech Lot B2 ESR 4.8 Ohm (spec <0.2 Ohm)',
    }),
    legalHold: true,
  });

  // 6. Seed Customer RMA Portal Invite (salted scrypt PIN: 482910)
  state.portalInvites.push({
    id: 'inv_demo_nordgrid',
    customerId: 'cust_nordgrid_emea',
    customerName: 'NordGrid Energy GmbH',
    contactEmail: 'service@nordgrid.example',
    pinHash: hashPin('482910'),
    active: true,
    createdBy: admin.name,
    createdAt: '2026-08-01T09:00:00.000Z',
  });

  appendAudit(state, {
    action: 'factory.seeded',
    actor: admin,
    targetId: '81-warrantyforge',
    details: { customers: state.customers.length, policies: state.policies.length, serials: state.serials.length, claims: state.claims.length },
  });

  return state;
}

module.exports = { createInitialState };
