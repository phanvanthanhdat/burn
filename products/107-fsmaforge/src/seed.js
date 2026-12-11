'use strict';

const {
  sha256Hex,
  hashSecretPin,
  ensureSigningKeys,
  ensurePortalSecret,
  signCertificate,
  appendAudit,
} = require('./security');
const { computeGs1CheckDigit } = require('./fsma-engine');
const { storeVaultDocument } = require('./vault-engine');
const {
  registerFoodProduct,
  recordCteEvent,
  recordHaccpCcpCheck,
  registerFsvpSupplier,
  recordMockRecallDrill,
  createRecallIncident,
} = require('./compliance-engine');

function makeGs1(body) {
  return `${body}${computeGs1CheckDigit(body)}`;
}

function createSeedState() {
  const now = new Date().toISOString();
  const state = {
    meta: {
      product: 'FSMAForge',
      version: '1.0.0',
      standards: ['FDA FSMA Section 204 (21 CFR Part 1 Subpart S)', '21 CFR Part 117 HACCP', '21 CFR Part 1 Subpart L FSVP', 'EU Reg. (EC) No 178/2002'],
      createdAt: now,
    },
    apiKeys: [
      {
        id: 'usr_admin',
        name: 'Elena Vance (Admin)',
        role: 'ADMIN',
        regionScope: 'ALL',
        keyHash: sha256Hex('fsma_adm_demo_001'),
        esigPinHash: hashSecretPin('9001'),
        active: true,
      },
      {
        id: 'usr_pcqi',
        name: 'Dr. Marcus Chen (PCQI Lead)',
        role: 'PCQI_FOOD_SAFETY_LEAD',
        regionScope: 'ALL',
        keyHash: sha256Hex('fsma_pcqi_demo_001'),
        esigPinHash: hashSecretPin('2041'),
        active: true,
      },
      {
        id: 'usr_fsqa',
        name: 'Hannah Lindqvist (FSQA Director)',
        role: 'FSQA_DIRECTOR',
        regionScope: 'ALL',
        keyHash: sha256Hex('fsma_fsqa_demo_001'),
        esigPinHash: hashSecretPin('2042'),
        active: true,
      },
      {
        id: 'usr_ops',
        name: 'Carlos Rivera (Traceability Ops)',
        role: 'TRACEABILITY_OPS',
        regionScope: 'US_FDA',
        keyHash: sha256Hex('fsma_ops_demo_001'),
        esigPinHash: hashSecretPin('2043'),
        active: true,
      },
      {
        id: 'usr_eu',
        name: 'Claire Moreau (EU Export Liaison)',
        role: 'US_EU_EXPORT_LIAISON',
        regionScope: 'EU_UK',
        keyHash: sha256Hex('fsma_eu_demo_001'),
        esigPinHash: hashSecretPin('2044'),
        active: true,
      },
      {
        id: 'usr_aud',
        name: 'Samir Patel (External Auditor)',
        role: 'AUDITOR',
        regionScope: 'ALL',
        keyHash: sha256Hex('fsma_aud_demo_001'),
        esigPinHash: null,
        active: true,
      },
    ],
    signingKeys: [],
    portalSecret: null,
    revokedJtis: [],
    regionFreezes: {
      US_FDA: { active: false, reason: null, updatedAt: null },
      EU_UK: { active: false, reason: null, updatedAt: null },
      APAC_EXPORT: { active: false, reason: null, updatedAt: null },
    },
    products: [],
    controls: [],
    cteEvents: [],
    ccpChecks: [],
    fsvpSuppliers: [],
    recalls: [],
    mockDrills: [],
    waivers: [],
    portalInvites: [],
    portalInquiries: [],
    webhooks: [],
    webhookDeliveries: [],
    radarHistory: [],
    lastRadarRunAt: null,
    vault: null,
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);

  const opsActor = state.apiKeys.find((u) => u.id === 'usr_ops');
  const pcqiActor = state.apiKeys.find((u) => u.id === 'usr_pcqi');
  const euActor = state.apiKeys.find((u) => u.id === 'usr_eu');

  // Valid GS1 identifiers computed deterministically
  const glnNordicPlant = makeGs1('061414100101');
  const glnPortLanding = makeGs1('061414100102');
  const glnUsDistributorA = makeGs1('061414100103');
  const glnUsDistributorB = makeGs1('061414100104');
  const glnNorwaySupplier = makeGs1('707012300201');
  const gtinSalmon = makeGs1('1061414100501');
  const ssccPalletA = makeGs1('00614141000000101');
  const ssccPalletB = makeGs1('00614141000000102');

  const glnEuPackhouse = makeGs1('871234500301');
  const glnEuFarm = makeGs1('871234500302');
  const glnEuRetailer = makeGs1('871234500303');
  const gtinSpinach = makeGs1('1871234500602');

  // Product 1: US_FDA FTL Cold-Smoked Salmon — fully compliant & certified PASS
  const salmon = registerFoodProduct(
    state,
    {
      id: 'prod_salmon_01',
      name: 'Atlantic Cold-Smoked Salmon Fillets',
      sku: 'SALM-SMK-250G',
      region: 'US_FDA',
      facilityName: 'Pacific Cold-Chain Smokehouse #1 (Seattle, WA)',
      facilityGln: glnNordicPlant,
      gtin14: gtinSalmon,
      fdaFfrn: '14829305174',
      importerDuns: '08-412-9931',
      pcqiName: 'Dr. Marcus Chen, PCQI',
      ftlCategory: 'FINFISH_CRUSTACEANS_MOLLUSCS',
      isImportedToUs: true,
      exportedToEu: false,
      ingredientStatement: 'Atlantic Salmon (Fish), Sea Salt, Natural Oak Smoke',
      declaredAllergens: ['FISH'],
    },
    opsActor
  );

  // Mark all 12 controls PASS for prod_salmon_01
  for (const ctl of state.controls.filter((c) => c.productId === salmon.id)) {
    ctl.status = 'PASS';
    ctl.evidenceRef = `VERIFIED-${ctl.code}-2026`;
  }

  // Build complete 4-hop CTE genealogy graph for Salmon
  recordCteEvent(
    state,
    {
      productId: salmon.id,
      cteType: 'FIRST_LAND_BASED_RECEIVING',
      tlc: 'TLC-SALM-RAW-01',
      tlcSourceGln: glnPortLanding,
      locationGln: glnPortLanding,
      eventDate: '2026-12-01T08:15:00Z',
      vesselName: 'FV Fjord Harvester',
      harvestDateRange: '2026-11-28/2026-11-30',
      productDescription: 'Fresh Head-On Gutted Atlantic Salmon',
      quantity: 1200,
      unit: 'KG',
      recordedTempC: 1.8,
    },
    opsActor
  );

  recordCteEvent(
    state,
    {
      productId: salmon.id,
      cteType: 'TRANSFORMATION',
      tlc: 'TLC-SALM-SMK-02',
      tlcSourceGln: glnNordicPlant,
      locationGln: glnNordicPlant,
      eventDate: '2026-12-02T14:30:00Z',
      productDescription: 'Cold-Smoked Vacuum-Packed Salmon Fillets 250g',
      quantity: 960,
      unit: 'KG',
      inputTlcs: [{ tlc: 'TLC-SALM-RAW-01', quantity: 1200, unit: 'KG' }],
      killStepApplied: false,
      recordedTempC: 2.1,
    },
    opsActor
  );

  recordCteEvent(
    state,
    {
      productId: salmon.id,
      cteType: 'SHIPPING',
      tlc: 'TLC-SALM-SMK-02',
      tlcSourceGln: glnNordicPlant,
      shipFromGln: glnNordicPlant,
      shipToGln: glnUsDistributorA,
      eventDate: '2026-12-03T06:00:00Z',
      productDescription: 'Cold-Smoked Salmon Fillets — West Coast Cold Hub',
      quantity: 560,
      unit: 'KG',
      referenceDocType: 'BOL',
      referenceDocNumber: 'BOL-2026-88410',
      sscc18: ssccPalletA,
      recordedTempC: 2.4,
    },
    opsActor
  );

  recordCteEvent(
    state,
    {
      productId: salmon.id,
      cteType: 'SHIPPING',
      tlc: 'TLC-SALM-SMK-02',
      tlcSourceGln: glnNordicPlant,
      shipFromGln: glnNordicPlant,
      shipToGln: glnUsDistributorB,
      eventDate: '2026-12-03T09:15:00Z',
      productDescription: 'Cold-Smoked Salmon Fillets — Midwest Grocery DC',
      quantity: 400,
      unit: 'KG',
      referenceDocType: 'ASN',
      referenceDocNumber: 'ASN-2026-88411',
      sscc18: ssccPalletB,
      recordedTempC: 2.2,
    },
    opsActor
  );

  // In-spec HACCP CCP check for Salmon
  recordHaccpCcpCheck(
    state,
    {
      productId: salmon.id,
      tlc: 'TLC-SALM-SMK-02',
      ccpCode: 'CCP-1A',
      ccpName: 'Cold-Chain Brine & Vacuum Chill Verification',
      ccpType: 'COLD_CHAIN_CHILL',
      measuredValue: 2.2,
      criticalLimitMax: 3.3,
    },
    opsActor
  );

  // Verified FSVP foreign supplier for Salmon
  const fsvpNo = registerFsvpSupplier(
    state,
    {
      productId: salmon.id,
      supplierName: 'Nordic Fjord Aquaculture AS',
      countryCode: 'NO',
      dunsNumber: '51-209-4482',
      fdaFfrn: '17904562811',
      supplierGln: glnNorwaySupplier,
      gfsiScheme: 'BAP_4_STAR',
      sahcodhaHazard: true,
    },
    opsActor
  );
  fsvpNo.status = 'VERIFIED_APPROVED';
  fsvpNo.approvedBy = pcqiActor.id;
  fsvpNo.approvedAt = now;
  fsvpNo.cert = signCertificate(state, 'FSFV1', {
    supplierId: fsvpNo.id,
    productId: salmon.id,
    supplierName: fsvpNo.supplierName,
    dunsNumber: fsvpNo.dunsNumber,
    esig: {
      printedName: pcqiActor.name,
      actorId: pcqiActor.id,
      role: pcqiActor.role,
      signatureMeaning: 'FSVP_SUPPLIER_APPROVED',
      signedAt: now,
    },
  });

  // Certified 24h Mock Recall Drill for Salmon (completed in 42 minutes, 100% mass-balance recovery)
  const drill1 = recordMockRecallDrill(
    state,
    {
      productId: salmon.id,
      targetTlc: 'TLC-SALM-SMK-02',
      elapsedMinutes: 42,
      massBalanceRecoveryPct: 100,
    },
    opsActor
  );
  drill1.status = 'CERTIFIED_PASS';
  drill1.certifiedBy = pcqiActor.id;
  drill1.certifiedAt = now;
  drill1.cert = signCertificate(state, 'FSMR1', {
    drillId: drill1.id,
    productId: salmon.id,
    targetTlc: 'TLC-SALM-SMK-02',
    elapsedMinutes: 42,
    massBalanceRecoveryPct: 100,
    esig: {
      printedName: pcqiActor.name,
      actorId: pcqiActor.id,
      role: pcqiActor.role,
      signatureMeaning: 'MOCK_RECALL_CERTIFIED',
      signedAt: now,
    },
  });

  // Certify Salmon Traceability Plan (FSTP1)
  salmon.planCertified = true;
  salmon.planCert = signCertificate(state, 'FSTP1', {
    productId: salmon.id,
    sku: salmon.sku,
    gtin14: salmon.gtin14,
    facilityGln: salmon.facilityGln,
    fdaFfrn: salmon.fdaFfrn,
    ftlCategory: salmon.classification.ftlCategory,
    readinessPct: 100,
    esig: {
      printedName: pcqiActor.name,
      actorId: pcqiActor.id,
      role: pcqiActor.role,
      signatureMeaning: 'TRACEABILITY_PLAN_CERTIFIED',
      signedAt: now,
    },
  });

  // Product 2: EU_UK FTL Fresh-Cut Baby Spinach — BLOCKED (open CCP cold-chain excursion + 2 IN_PROGRESS controls + pending drill)
  const spinach = registerFoodProduct(
    state,
    {
      id: 'prod_greens_02',
      name: 'Organic Fresh-Cut Baby Spinach Clamshell',
      sku: 'SPIN-ORG-150G',
      region: 'EU_UK',
      facilityName: 'Rotterdam Fresh-Cut Packhouse #2 (NL)',
      facilityGln: glnEuPackhouse,
      gtin14: gtinSpinach,
      fdaFfrn: '19304827165',
      pcqiName: 'Claire Moreau, EU Food Safety Lead',
      ftlCategory: 'LEAFY_GREENS_FRESH_CUT',
      isImportedToUs: false,
      exportedToEu: true,
      ingredientStatement: 'Triple-Washed Organic Baby Spinach Leaves',
      declaredAllergens: [],
    },
    euActor
  );

  // Mark 10 of 12 controls PASS so 2 remain IN_PROGRESS for remediation demos
  const spinControls = state.controls.filter((c) => c.productId === spinach.id);
  for (let i = 0; i < spinControls.length; i += 1) {
    if (i < 10) {
      spinControls[i].status = 'PASS';
      spinControls[i].evidenceRef = `VERIFIED-${spinControls[i].code}-EU`;
    }
  }

  recordCteEvent(
    state,
    {
      productId: spinach.id,
      cteType: 'INITIAL_PACKING',
      tlc: 'TLC-SPIN-EU-01',
      tlcSourceGln: glnEuPackhouse,
      locationGln: glnEuPackhouse,
      eventDate: '2026-12-05T05:30:00Z',
      productDescription: 'Fresh-Cut Baby Spinach 150g Clamshell',
      quantity: 450,
      unit: 'KG',
      sourceHarvestRef: `HARV-FIELD-NL42-${glnEuFarm}`,
      recordedTempC: 6.2, // triggers cold-chain excursion warning (>4.4°C)
    },
    euActor
  );

  recordCteEvent(
    state,
    {
      productId: spinach.id,
      cteType: 'SHIPPING',
      tlc: 'TLC-SPIN-EU-01',
      tlcSourceGln: glnEuPackhouse,
      shipFromGln: glnEuPackhouse,
      shipToGln: glnEuRetailer,
      eventDate: '2026-12-05T11:00:00Z',
      productDescription: 'Fresh-Cut Baby Spinach — Benelux Retail Hub',
      quantity: 450,
      unit: 'KG',
      referenceDocType: 'CMR',
      referenceDocNumber: 'CMR-EU-55901',
      recordedTempC: 5.9,
    },
    euActor
  );

  // Open HACCP CCP cold-chain deviation keeping Spinach blocked
  recordHaccpCcpCheck(
    state,
    {
      productId: spinach.id,
      tlc: 'TLC-SPIN-EU-01',
      ccpCode: 'CCP-2B',
      ccpName: 'Hydro-Cooler Wash & Pack Cold Chain',
      ccpType: 'COLD_CHAIN_CHILL',
      measuredValue: 6.2,
      criticalLimitMax: 4.4,
    },
    euActor
  );

  // Seed one closed historical recall on Salmon for rich reporting
  const histRecall = createRecallIncident(
    state,
    {
      productId: salmon.id,
      affectedTlc: 'TLC-SALM-RAW-01',
      recallClass: 'CLASS_II',
      hazardCategory: 'TEMPERATURE_ABUSE_PREVENTIVE',
      summary: 'Preventive dock-door temperature check — verified in-spec prior to retail dispatch',
      affectedUnits: 120,
      rfrSubmittedAt: now,
      sortableSpreadsheetSubmittedAt: now,
    },
    opsActor
  );
  histRecall.status = 'CLOSED';
  histRecall.effectivenessPct = 100;
  histRecall.closedBy = pcqiActor.id;
  histRecall.closedAt = now;

  // Store 2 encrypted AES-256-GCM records in 2-year / 3-year food safety vault
  storeVaultDocument(
    state,
    {
      productId: salmon.id,
      region: 'US_FDA',
      artifactType: 'FSMA_204_TRACEABILITY_PLAN',
      title: '2026 Written FSMA Section 204 Traceability Plan & FTL Commodity Map (Seattle Smokehouse)',
      content: JSON.stringify({
        facilityGln: glnNordicPlant,
        fdaFfrn: '14829305174',
        tlcAssignmentProcedure: 'TLC assigned at First Land-Based Receiving and Transformation batches via GS1-128 AI(10)',
        pointOfContact: 'Dr. Marcus Chen, PCQI — 24h FDA Traceability Desk',
      }),
      retentionMonths: 24,
    },
    pcqiActor
  );

  storeVaultDocument(
    state,
    {
      productId: spinach.id,
      region: 'EU_UK',
      artifactType: 'EU_178_HACCP_PLAN',
      title: 'Rotterdam Fresh-Cut Packhouse HACCP & EU 178/2002 Art. 18 Traceability SOP',
      content: 'Validated wash-water ORP >= 650mV and cold-chain <= 4.4C continuous logging.',
      exportedToEu: true,
      retentionMonths: 36,
    },
    euActor
  );

  // Active PIN-gated FDA Investigator / Supply-Chain Partner Portal invite (PIN: 204889)
  state.portalInvites.push({
    id: 'inv_fda_001',
    partnerName: 'FDA ORA District 10 Traceability Investigator',
    partnerType: 'FDA_INVESTIGATOR',
    region: 'US_FDA',
    productIds: [salmon.id],
    pinHash: hashSecretPin('204889'),
    status: 'ACTIVE',
    expiresAt: new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString(),
    createdBy: pcqiActor.id,
    createdAt: now,
  });

  appendAudit(state, {
    action: 'FACTORY_SEED_INITIALIZED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    regionScope: 'ALL',
    resourceType: 'system',
    resourceId: 'fsmaforge',
    summary: 'Initialized FSMAForge with 2 FTL food facilities, 4-hop CTE genealogy graph, HACCP CCP, FSVP & 2-yr encrypted vault',
  });

  return state;
}

module.exports = { createSeedState, makeGs1 };
