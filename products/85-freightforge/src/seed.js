'use strict';

const { ensureSigningKeys, hashPin, appendAudit } = require('./security');
const { createRateCard, registerShipment, auditFreightInvoice } = require('./audit-engine');
const { createCarrierClaim, runRecoveryRadar } = require('./claim-engine');
const { storeVaultDocument } = require('./vault-engine');

function createInitialState() {
  const systemActor = { id: 'usr_system', name: 'FreightForge Seed', email: 'system@freightforge.local', role: 'ADMIN' };
  const opsActor = { id: 'usr_ops', name: 'Maya Lin (Ops)', email: 'ops@freightforge.local', role: 'LOGISTICS_OPS' };

  const state = {
    meta: {
      product: 'FreightForge',
      version: '1.0.0',
      createdAt: new Date().toISOString(),
    },
    apiKeys: [
      { key: 'ff_admin_key', id: 'usr_admin', name: 'Global Freight Admin', email: 'admin@freightforge.local', role: 'ADMIN', regionScope: 'ALL' },
      { key: 'ff_cfo_key', id: 'usr_cfo', name: 'Elena Vance (Supply Chain CFO)', email: 'cfo@freightforge.local', role: 'SUPPLY_CHAIN_CFO', regionScope: 'ALL' },
      { key: 'ff_audit_mgr_key', id: 'usr_audit_mgr', name: 'Marcus Chen (Freight Audit Mgr)', email: 'auditmgr@freightforge.local', role: 'FREIGHT_AUDIT_MGR', regionScope: 'ALL' },
      { key: 'ff_ops_key', id: 'usr_ops', name: 'Maya Lin (Logistics Ops)', email: 'ops@freightforge.local', role: 'LOGISTICS_OPS', regionScope: 'ALL' },
      { key: 'ff_us_west_key', id: 'usr_west', name: 'Devon Park (US_WEST Traffic Mgr)', email: 'west@freightforge.local', role: 'REGIONAL_TRAFFIC_MGR', regionScope: 'US_WEST' },
      { key: 'ff_auditor_key', id: 'usr_auditor', name: 'Priya Nair (External Auditor)', email: 'auditor@freightforge.local', role: 'AUDITOR', regionScope: 'ALL' },
    ],
    governance: {
      globalAuditFreeze: false,
      freezeReason: null,
      freezeUpdatedBy: null,
      freezeUpdatedAt: null,
    },
    rateCards: [],
    shipments: [],
    invoices: [],
    claims: [],
    settlements: [],
    exceptions: [],
    journalEntries: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
    radar: {},
  };

  ensureSigningKeys(state);

  // 1. Seed 4 realistic carrier rate cards across PARCEL, LTL, FTL, OCEAN_DRAYAGE
  const rcUps = createRateCard(state, systemActor, {
    id: 'rc_ups_west',
    scac: 'UPSN',
    carrierName: 'United Parcel Service (Enterprise)',
    mode: 'PARCEL',
    regionCode: 'US_WEST',
    contractCode: 'CTR-UPSN-2026-WEST',
    dimDivisor: 166,
    ratePerLbCents: 185,
    contractFscBps: 1650,
    autoApproveToleranceCents: 500,
    dualControlThresholdCents: 250000,
    gsrEligible: true,
  });

  const rcOdfl = createRateCard(state, systemActor, {
    id: 'rc_odfl_east',
    scac: 'ODFL',
    carrierName: 'Old Dominion Freight Line',
    mode: 'LTL',
    regionCode: 'US_EAST',
    contractCode: 'CTR-ODFL-2026-EAST',
    dimDivisor: 194,
    ratePerLbCents: 38,
    contractFscBps: 2850,
    accessorialCapsCents: {
      LIFTGATE: 8500,
      RESIDENTIAL: 7000,
      INSIDE_DELIVERY: 11500,
      LIMITED_ACCESS: 9500,
      ADDR_CORR: 1800,
    },
    autoApproveToleranceCents: 500,
    dualControlThresholdCents: 250000,
  });

  const rcXpo = createRateCard(state, systemActor, {
    id: 'rc_xpo_west',
    scac: 'XPOL',
    carrierName: 'XPO Truckload & Dedicated',
    mode: 'FTL',
    regionCode: 'US_WEST',
    contractCode: 'CTR-XPOL-2026-FTL',
    contractFscBps: 2400,
    freeTimeMinutes: 120,
    detentionRatePerHourCents: 7500,
    autoApproveToleranceCents: 500,
    dualControlThresholdCents: 250000,
  });

  const rcMaersk = createRateCard(state, systemActor, {
    id: 'rc_maeu_west',
    scac: 'MAEU',
    carrierName: 'Maersk Line Ocean & Port Drayage',
    mode: 'OCEAN_DRAYAGE',
    regionCode: 'US_WEST',
    contractCode: 'CTR-MAEU-2026-LA',
    contractFscBps: 0,
    oceanFreeDays: 4,
    oceanDemurrageDailyCents: 22500,
    autoApproveToleranceCents: 500,
    dualControlThresholdCents: 500000,
  });

  // 2. Seed realistic shipments across all 4 modes
  const shpParcel = registerShipment(state, opsActor, {
    id: 'shp_parcel_ups_01',
    rateCardId: rcUps.id,
    regionCode: 'US_WEST',
    trackingNumber: '1Z999AA10123456784',
    bolNumber: 'BOL-UPS-9001',
    origin: 'Ontario, CA',
    destination: 'Seattle, WA',
    costCenter: 'CC-ECOM-WEST',
    serviceLevel: 'NEXT_DAY_AIR',
    serviceGuaranteed: true,
    actualWeightLbs: 14,
    dimensionsIn: { length: 24, width: 18, height: 16 }, // 6912 in^3 -> /166 = 42 lbs, /139 = 50 lbs!
    expectedDeliveryDate: '2026-11-28',
    actualDeliveryDate: '2026-11-30', // 2 days late -> GSR 100% transport refund eligible (within 15 days of 2026-12-06!)
    podSigned: true,
  });

  const shpLtl = registerShipment(state, opsActor, {
    id: 'shp_ltl_odfl_01',
    rateCardId: rcOdfl.id,
    regionCode: 'US_EAST',
    proNumber: 'PRO-ODFL-884120',
    bolNumber: 'BOL-ODFL-4401',
    origin: 'Newark, NJ',
    destination: 'Atlanta, GA',
    costCenter: 'CC-DIST-EAST',
    serviceLevel: 'LTL_STANDARD',
    actualWeightLbs: 850,
    dimensionsIn: { length: 48, width: 40, height: 60 }, // 66.67 ft^3 -> 12.75 PCF -> True NMFC Class 85
    contractedLinehaulCents: 45220,
    approvedAccessorials: [], // Liftgate NOT approved!
    expectedDeliveryDate: '2026-11-20',
    actualDeliveryDate: '2026-11-20',
    podSigned: true,
  });

  const shpFtlClean = registerShipment(state, opsActor, {
    id: 'shp_ftl_xpo_01',
    rateCardId: rcXpo.id,
    regionCode: 'US_WEST',
    proNumber: 'PRO-XPO-551090',
    bolNumber: 'BOL-XPO-3100',
    origin: 'Phoenix, AZ',
    destination: 'Denver, CO',
    costCenter: 'CC-MFG-WEST',
    serviceLevel: 'FTL_DRY_VAN',
    actualWeightLbs: 34000,
    dimensionsIn: { length: 48, width: 40, height: 48 },
    contractedLinehaulCents: 185000,
    expectedDeliveryDate: '2026-11-25',
    actualDeliveryDate: '2026-11-25',
    podSigned: true,
    gateInAt: '2026-11-25T08:00:00Z',
    gateOutAt: '2026-11-25T09:45:00Z', // 105 min < 120 min free time
  });

  const shpOceanOsra = registerShipment(state, opsActor, {
    id: 'shp_ocean_maeu_01',
    rateCardId: rcMaersk.id,
    regionCode: 'US_WEST',
    bolNumber: 'MAEU249108821',
    containerNumber: 'MSKU9044127',
    origin: 'Port of Los Angeles, CA',
    destination: 'Inland Empire DC, CA',
    costCenter: 'CC-IMPORT-WEST',
    serviceLevel: 'OCEAN_FCL_40HC',
    actualWeightLbs: 41000,
    dimensionsIn: { length: 480, width: 96, height: 108 },
    contractedLinehaulCents: 140000,
    lastFreeDayDate: '2026-10-10',
    containerReturnedDate: '2026-10-14', // 4 overdue days, but billed 38 days later!
    carrierOrPortFaultDays: 1,
    podSigned: true,
  });

  const shpCarmack = registerShipment(state, opsActor, {
    id: 'shp_ltl_carmack_01',
    rateCardId: rcOdfl.id,
    regionCode: 'US_EAST',
    proNumber: 'PRO-ODFL-992014',
    bolNumber: 'BOL-ODFL-9914',
    origin: 'Chicago, IL',
    destination: 'Boston, MA',
    costCenter: 'CC-DIST-EAST',
    serviceLevel: 'LTL_STANDARD',
    actualWeightLbs: 600,
    dimensionsIn: { length: 48, width: 40, height: 48 },
    contractedLinehaulCents: 68000,
    declaredValueCents: 1850000, // $18,500 server rack damaged in transit
    releasedValuePerLbCents: 2500, // $25/lb released value cap -> $15,000 max recoverable under Carmack
    expectedDeliveryDate: '2026-11-18',
    actualDeliveryDate: '2026-11-19',
    podSigned: true,
  });

  // 3. Seed audited invoices
  const invUps = auditFreightInvoice(state, opsActor, {
    id: 'finv_ups_dim_gsr',
    invoiceNumber: 'INV-UPS-2026-1101',
    invoiceIssuedDate: '2026-12-01',
    shipmentId: shpParcel.id,
    billedDimDivisor: 139, // Breach: retail 139 (50 lbs) instead of contracted 166 (42 lbs)
    billedLinehaulCents: 9250, // 50 * 185 = 9250 vs contracted 42 * 185 = 7770
    billedFscCents: 1850, // Overcharged FSC vs 16.5% of 7770 = 1282
  });

  const invOdfl = auditFreightInvoice(state, opsActor, {
    id: 'finv_odfl_reclass',
    invoiceNumber: 'INV-ODFL-2026-8841',
    invoiceIssuedDate: '2026-11-24',
    shipmentId: shpLtl.id,
    billedNmfcClass: 150, // Unauthorized reclass from Class 85 to 150 without W&I cert!
    hasWiCertificate: false,
    billedLinehaulCents: 71060,
    billedFscCents: 20252,
    billedAccessorials: [{ code: 'LIFTGATE', billedCents: 14500 }], // Unapproved liftgate
  });

  auditFreightInvoice(state, opsActor, {
    id: 'finv_xpo_clean',
    invoiceNumber: 'INV-XPO-2026-5510',
    invoiceIssuedDate: '2026-11-26',
    shipmentId: shpFtlClean.id,
    billedLinehaulCents: 185000,
    billedFscCents: 44400, // Exact 24.00% FSC
    billedDetentionDemurrageCents: 0,
  });

  auditFreightInvoice(state, opsActor, {
    id: 'finv_maeu_osra_violation',
    invoiceNumber: 'INV-MAEU-2026-9044',
    invoiceIssuedDate: '2026-11-21', // 38 days after container return 2026-10-14 -> FMC 46 CFR §541.7 violation!
    shipmentId: shpOceanOsra.id,
    billedLinehaulCents: 140000,
    billedFscCents: 0,
    billedDetentionDemurrageCents: 90000, // 4 days * $225 -> legally uncollectible ($0 due for D&D)!
  });

  // 4. Seed active claims (GSR + Carmack Loss/Damage)
  createCarrierClaim(state, opsActor, {
    id: 'clm_demo_gsr_ups',
    claimNumber: 'CLM-UPSN-GSR-01',
    claimType: 'PARCEL_GSR_LATE',
    shipmentId: shpParcel.id,
    invoiceId: invUps.invoice.id,
    triggerDate: '2026-11-28',
    asOfDate: '2026-12-06',
    claimedAmountCents: invUps.invoice.overchargeCents,
    reason: 'UPS Next Day Air arrived 2 days late + retail DIM divisor 139 applied instead of contracted 166.',
  });

  createCarrierClaim(state, opsActor, {
    id: 'clm_demo_carmack_odfl',
    claimNumber: 'CLM-ODFL-CMK-01',
    claimType: 'CARMACK_LOSS_DAMAGE',
    shipmentId: shpCarmack.id,
    triggerDate: '2026-11-19',
    asOfDate: '2026-12-06',
    claimedAmountCents: 1850000, // $18,500 claimed; released value cap = 600 lbs * $25 = $15,000
    reason: 'Forklift puncture damage noted on signed delivery receipt for precision server rack.',
  });

  // 5. Seed encrypted 7-year BOL/POD vault document under legal hold
  storeVaultDocument(state, opsActor, {
    id: 'vdoc_seed_bol_odfl',
    carrierId: rcOdfl.id,
    regionCode: 'US_EAST',
    shipmentId: shpLtl.id,
    docType: 'BOL_POD',
    title: 'Signed BOL-ODFL-4401 & Dock Scale Density Ticket (Class 85)',
    content: JSON.stringify({
      bolNumber: 'BOL-ODFL-4401',
      proNumber: 'PRO-ODFL-884120',
      verifiedWeightLbs: 850,
      dimensionsIn: '48x40x60',
      calculatedDensityPcf: 12.75,
      nmfcClass: 85,
      liftgateRequested: false,
      dockReceiverSignature: 'R. Alvarez (2026-11-20T14:22:00Z)',
    }),
    legalHold: true,
    legalHoldReason: '7-Year LTL NMFC Reclassification & Overcharge Dispute Evidence Hold',
  });

  // 6. Seed Demo Carrier Dispute Portal Invite for UPSN (PIN: 749215)
  state.portalInvites.push({
    id: 'inv_demo_carrier_ups',
    carrierId: rcUps.id,
    scac: rcUps.scac,
    carrierName: rcUps.carrierName,
    regionCode: rcUps.regionCode,
    contactEmail: 'billing-disputes@ups-demo.example',
    pinHash: hashPin('749215'),
    active: true,
    createdBy: 'system@freightforge.local',
    createdAt: new Date().toISOString(),
  });

  runRecoveryRadar(state, systemActor, { asOfDate: '2026-12-06' });
  appendAudit(state, {
    action: 'system.seeded',
    actor: systemActor,
    details: { rateCards: state.rateCards.length, shipments: state.shipments.length, invoices: state.invoices.length },
  });

  return state;
}

module.exports = { createInitialState };
