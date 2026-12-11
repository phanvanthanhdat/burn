import {
  appendAuditChain,
  generateEd25519KeyRecord,
  generateId,
  hashPin,
  signCertificate,
} from './security.js';
import { classifyOffshoreFacility, generateValidImoNumber } from './rig-engine.js';
import { createInitialControlStates } from './compliance-engine.js';
import { generateKekRecord, sealEvidence } from './vault-engine.js';

export function buildSeedState(options = {}) {
  const signingKey = generateEd25519KeyRecord('rgsf');
  const vaultKek = generateKekRecord(1);
  const totpSecret = options.totpSecret || 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';

  const f1Class = classifyOffshoreFacility({
    facilityType: 'DRILLSHIP',
    jurisdiction: 'US_OCS',
    waterDepthMeters: 2450,
    wellPressurePsi: 14800,
    hydrocarbonInventoryTonnes: 320,
    h2sPresent: true,
    crewPob: 185,
  });

  const f2Class = classifyOffshoreFacility({
    facilityType: 'FPSO_VESSEL',
    jurisdiction: 'NORWAY_NCS',
    waterDepthMeters: 380,
    wellPressurePsi: 6200,
    hydrocarbonInventoryTonnes: 125000,
    h2sPresent: true,
    crewPob: 110,
  });

  const f3Class = classifyOffshoreFacility({
    facilityType: 'FIXED_PLATFORM',
    jurisdiction: 'UK_NCS',
    waterDepthMeters: 140,
    wellPressurePsi: 8400,
    hydrocarbonInventoryTonnes: 450,
    h2sPresent: false,
    crewPob: 92,
  });

  const facilities = [
    {
      id: 'fac_gom_deepwater_01',
      name: 'GoM Explorer VII (Ultra-Deepwater Drillship)',
      facilityType: 'DRILLSHIP',
      jurisdiction: 'US_OCS',
      waterDepthMeters: 2450,
      wellPressurePsi: 14800,
      hydrocarbonInventoryTonnes: 320,
      h2sPresent: true,
      crewPob: 185,
      identifiers: {
        apiWellNumber: '60-817-40123-00-00',
        bseeComplexId: 'BSEE-OP-02481-C104',
        imoNumber: generateValidImoNumber('962152'),
        nordicUkFieldId: null,
        primaryAssetId: 'BOP-MUX-BLUE01',
      },
      classification: f1Class,
      controls: createInitialControlStates([]),
      createdAt: '2026-11-15T08:00:00.000Z',
    },
    {
      id: 'fac_ncs_fpso_02',
      name: 'Nordic Sovereign FPSO (Barents Sea)',
      facilityType: 'FPSO_VESSEL',
      jurisdiction: 'NORWAY_NCS',
      waterDepthMeters: 380,
      wellPressurePsi: 6200,
      hydrocarbonInventoryTonnes: 125000,
      h2sPresent: true,
      crewPob: 110,
      identifiers: {
        apiWellNumber: null,
        bseeComplexId: null,
        imoNumber: generateValidImoNumber('974831'),
        nordicUkFieldId: 'NPDID-4481920',
        primaryAssetId: 'FPSO-ESD-TUR01',
      },
      classification: f2Class,
      controls: createInitialControlStates(['RIG-15']),
      createdAt: '2026-11-20T10:30:00.000Z',
    },
    {
      id: 'fac_uk_platform_03',
      name: 'Caledonia Alpha Fixed Platform',
      facilityType: 'FIXED_PLATFORM',
      jurisdiction: 'UK_NCS',
      waterDepthMeters: 140,
      wellPressurePsi: 8400,
      hydrocarbonInventoryTonnes: 450,
      h2sPresent: false,
      crewPob: 92,
      identifiers: {
        apiWellNumber: null,
        bseeComplexId: null,
        imoNumber: null,
        nordicUkFieldId: 'UKNSTA-CNS-2104',
        primaryAssetId: 'SUB-XMT-WELL04',
      },
      classification: f3Class,
      controls: createInitialControlStates([]),
      createdAt: '2026-11-28T14:15:00.000Z',
    },
  ];

  const auditChain = [];
  appendAuditChain(auditChain, {
    actor: 'bootstrap',
    action: 'SYSTEM_INITIALIZED',
    facilityId: 'global',
    details: { facilitiesSeeded: facilities.length, standard: 'BSEE_30CFR250_HAVTIL_OSCR' },
  });

  const store = {
    meta: {
      service: 'RigSecForge',
      version: '1.0.0',
      emergencyFreeze: false,
      freezeReason: null,
      freezeActivatedAt: null,
      totpSecret,
      createdAt: new Date().toISOString(),
    },
    signingKeys: [signingKey],
    vaultKeks: [vaultKek],
    facilities,
    safetyGateRuns: [],
    firmwareGates: [],
    telemetryRuns: [],
    incidents: [],
    vendors: [
      {
        id: 'vnd_bop_oem_01',
        name: 'SubseaMax Well Control Systems',
        category: 'BOP_AND_SCM_OEM',
        facilityId: 'fac_gom_deepwater_01',
        iec62443Certified: true,
        lastAuditAt: '2026-10-01T00:00:00.000Z',
        certToken: null,
      },
    ],
    waivers: [
      {
        id: generateId('waiv'),
        facilityId: 'fac_ncs_fpso_02',
        controlId: 'RIG-15',
        status: 'ACTIVE',
        justification: 'DP-2 hydroacoustic beacon recalibration scheduled in drydock window',
        approvedBy: 'OIM + CISO Dual-2FA',
        createdAt: '2026-12-01T09:00:00.000Z',
        expiresAt: new Date(Date.now() + 30 * 86400000).toISOString(),
        certToken: null,
      },
    ],
    vaultEvidence: [],
    portalTokens: [
      {
        id: 'ptl_demo_bsee_01',
        facilityId: 'fac_gom_deepwater_01',
        regulatorName: 'BSEE Gulf of Mexico District Inspector',
        pinHash: hashPin('250734'),
        jti: null,
        token: null,
        revoked: false,
        createdAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 30 * 86400000).toISOString(),
      },
    ],
    revokedJtis: [],
    webhooks: [],
    webhookDeliveries: [],
    auditChain,
  };

  // Sign initial certificates for seeded entities
  const vndCert = signCertificate(
    'RGVN1',
    { vendorId: store.vendors[0].id, name: store.vendors[0].name, iec62443Certified: true },
    signingKey
  );
  store.vendors[0].certToken = vndCert.token;

  const wvCert = signCertificate(
    'RGWV1',
    { waiverId: store.waivers[0].id, facilityId: 'fac_ncs_fpso_02', controlId: 'RIG-15' },
    signingKey
  );
  store.waivers[0].certToken = wvCert.token;

  const ptlCert = signCertificate(
    'RGPT1',
    {
      portalId: store.portalTokens[0].id,
      facilityId: 'fac_gom_deepwater_01',
      regulatorName: store.portalTokens[0].regulatorName,
      expiresAt: store.portalTokens[0].expiresAt,
    },
    signingKey
  );
  store.portalTokens[0].token = ptlCert.token;
  store.portalTokens[0].jti = ptlCert.jti;

  sealEvidence(store, {
    facilityId: 'fac_gom_deepwater_01',
    title: 'API STD 53 BOP Deadman & Shear-Ram Test Record',
    category: 'BOP_WELL_CONTROL_EVIDENCE',
    actor: 'bootstrap',
    legalHold: true,
    content: {
      apiWellNumber: '60-817-40123-00-00',
      bopClosureTimeSec: 28,
      accumulatorPrechargePsi: 3180,
      witnessedBy: 'BSEE District Engineer',
    },
  });

  return store;
}
