'use strict';

const {
  sha256Hex,
  hashSecretPin,
  ensureSigningKeys,
  ensurePortalSecret,
  signCertificate,
  appendAudit,
} = require('./security');
const {
  classifyRailSucScope,
  buildDefaultTs50701Controls,
} = require('./railsec-engine');
const { storeVaultDocument } = require('./vault-engine');

const DEMO_KEYS = {
  ciso: 'rsf_ciso_demo_key_2026',
  admin: 'rsf_admin_demo_key_2026',
  sigLead: 'rsf_sig_lead_demo_key_2026',
  otEngineer: 'rsf_ot_eng_demo_key_2026',
  tuvLiaison: 'rsf_tuv_liaison_demo_key_2026',
  auditor: 'rsf_auditor_demo_key_2026',
};

const DEMO_ESIG_PINS = {
  ciso: '507011',
  admin: '624432',
  sigLead: '501593',
};

const DEMO_PORTAL_PIN = '807014';

function createInitialState() {
  const now = new Date();
  const nowIso = now.toISOString();
  const future90d = new Date(now.getTime() + 90 * 24 * 3600 * 1000).toISOString();
  const future2h = new Date(now.getTime() + 2 * 3600 * 1000).toISOString();
  const past40d = new Date(now.getTime() - 40 * 24 * 3600 * 1000).toISOString();
  const past30h = new Date(now.getTime() - 30 * 3600 * 1000).toISOString();

  const state = {
    version: '1.0.0',
    createdAt: nowIso,
    apiKeys: [
      {
        id: 'usr_rail_ciso',
        name: 'Dr. Lukas Weber (Rail CISO)',
        role: 'RAIL_CISO',
        assessorScope: 'ALL',
        keyHash: sha256Hex(DEMO_KEYS.ciso),
        esigPinHash: hashSecretPin(DEMO_ESIG_PINS.ciso),
        active: true,
      },
      {
        id: 'usr_admin',
        name: 'RailSecForge Platform Admin',
        role: 'ADMIN',
        assessorScope: 'ALL',
        keyHash: sha256Hex(DEMO_KEYS.admin),
        esigPinHash: hashSecretPin(DEMO_ESIG_PINS.admin),
        active: true,
      },
      {
        id: 'usr_sig_lead',
        name: 'Claire Moreau (Signalling Security Lead)',
        role: 'SIGNALLING_SECURITY_LEAD',
        assessorScope: 'ALL',
        keyHash: sha256Hex(DEMO_KEYS.sigLead),
        esigPinHash: hashSecretPin(DEMO_ESIG_PINS.sigLead),
        active: true,
      },
      {
        id: 'usr_ot_eng',
        name: 'Matteo Conti (Wayside ETCS OT Engineer)',
        role: 'WAYSIDE_OT_ENGINEER',
        assessorScope: 'ALL',
        keyHash: sha256Hex(DEMO_KEYS.otEngineer),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_tuv_liaison',
        name: 'Henrik Lindholm (TUV SUD ISA Liaison)',
        role: 'ISA_NOBO_LIAISON',
        assessorScope: 'TUV_SUD',
        keyHash: sha256Hex(DEMO_KEYS.tuvLiaison),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_auditor',
        name: 'ERA / NSA Compliance Auditor',
        role: 'AUDITOR',
        assessorScope: 'ALL',
        keyHash: sha256Hex(DEMO_KEYS.auditor),
        esigPinHash: null,
        active: true,
      },
    ],
    signingKeys: [],
    portalSecret: null,
    revokedJtis: [],
    sucs: [],
    controls: [],
    zones: [],
    isaReleases: [],
    maintenanceItems: [],
    incidents: [],
    oemSuppliers: [],
    waivers: [],
    freezes: [],
    radarRuns: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    vault: null,
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);

  // SuC 1: PASS — ICE 3neo Rhine-Alpine ETCS Level 2 High-Speed Corridor (TUV_SUD, EBA_DE)
  const suc1Scope = classifyRailSucScope({
    railDomain: 'ETCS_L2_L3_SIGNALLING',
    safetyIntegrityLevel: 'SIL4',
    targetSlT: 4,
    assessorBody: 'TUV_SUD',
    nationalAuthority: 'EBA_DE',
    frmcsOrGsmrConnected: true,
    crossBorderTenT: true,
    nis2EssentialOperator: true,
    dailyClosureEur: 195000,
  });

  const suc1 = {
    id: 'suc_rhine_etcs_l2',
    name: 'Rhine-Alpine ETCS L2 RBC & ICE 3neo EVC',
    uicEvn: '93 80 4080 012-1',
    rinfCorridorId: 'DE-HSL-2650',
    operatorName: 'EuroRail High-Speed Corridor GmbH',
    ...suc1Scope,
    createdAt: nowIso,
  };

  // SuC 2: BLOCKED — Metro Line 15 CBTC GoA4 Driverless Signalling (BUREAU_VERITAS, EPSF_FR)
  const suc2Scope = classifyRailSucScope({
    railDomain: 'CBTC_METRO_GOA4',
    safetyIntegrityLevel: 'SIL4',
    targetSlT: 4,
    assessorBody: 'BUREAU_VERITAS',
    nationalAuthority: 'EPSF_FR',
    frmcsOrGsmrConnected: true,
    crossBorderTenT: false,
    nis2EssentialOperator: true,
    dailyClosureEur: 225000,
  });

  const suc2 = {
    id: 'suc_metro_l15_cbtc',
    name: 'Metro Line 15 Driverless CBTC GoA4',
    uicEvn: '94 87 0150 042-3',
    rinfCorridorId: 'FR-MTR-0015',
    operatorName: 'Grand Paris Automated Metro Authority',
    ...suc2Scope,
    createdAt: nowIso,
  };

  state.sucs.push(suc1, suc2);

  const suc1Controls = buildDefaultTs50701Controls(suc1.id, suc1.assessorBody, 'VERIFIED');
  const suc2Controls = buildDefaultTs50701Controls(suc2.id, suc2.assessorBody, 'VERIFIED');
  // Introduce 2 real CENELEC TS 50701 gaps on Metro Line 15
  suc2Controls[3].status = 'NON_COMPLIANT';
  suc2Controls[3].evidenceSummary = 'EN 50159 Cat.3 HMAC key rotation overdue on wayside CBTC AP cluster';
  suc2Controls[5].status = 'IN_PROGRESS';
  suc2Controls[5].evidenceSummary = 'EN 50129 safety-cyber timing proof awaiting GoA4 brake-curve retest';
  state.controls.push(...suc1Controls, ...suc2Controls);

  // IEC 62443-4-2 Zones & Conduits
  const zone1Cert = signCertificate(state, 'RSZC1', {
    zoneId: 'zn_rhine_rbc_vital',
    sucId: suc1.id,
    targetSlT: 4,
    achievedSlA: 4,
    approvalStatus: 'ISA_CERTIFIED',
  });

  state.zones.push(
    {
      id: 'zn_rhine_rbc_vital',
      sucId: suc1.id,
      assessorBody: suc1.assessorBody,
      name: 'ETCS L2 Radio Block Centre (RBC) Vital Zone',
      zoneType: 'WAYSIDE_RBC_INTERLOCKING',
      supplierName: 'Siemens Mobility Rail',
      safetyIntegrityLevel: 'SIL4',
      targetSlT: 4,
      achievedSlA: 4,
      frImplemented: 7,
      openWirelessConduit: true,
      en50159Cat3Crypto: true,
      connectedToNonVitalIt: true,
      unidirectionalDiode: true,
      physicalTamperHardened: true,
      firmwareSha256: sha256Hex('siemens-rbc-etcs-b3r2-v4.8.1'),
      approvalStatus: 'ISA_CERTIFIED',
      certificate: zone1Cert.token,
      createdAt: nowIso,
    },
    {
      id: 'zn_rhine_evc_onboard',
      sucId: suc1.id,
      assessorBody: suc1.assessorBody,
      name: 'ICE 3neo Onboard ETCS Vital Computer (EVC)',
      zoneType: 'ETCS_ONBOARD_EVC',
      supplierName: 'Alstom Transport Signalling',
      safetyIntegrityLevel: 'SIL4',
      targetSlT: 4,
      achievedSlA: 4,
      frImplemented: 7,
      openWirelessConduit: true,
      en50159Cat3Crypto: true,
      connectedToNonVitalIt: true,
      unidirectionalDiode: true,
      physicalTamperHardened: true,
      firmwareSha256: sha256Hex('alstom-evc-b3r2-v6.2.0'),
      approvalStatus: 'APPROVED',
      certificate: zone1Cert.token,
      createdAt: nowIso,
    },
    {
      id: 'zn_metro_cbtc_radio',
      sucId: suc2.id,
      assessorBody: suc2.assessorBody,
      name: 'CBTC Wayside Track-to-Train 5.9GHz Radio Conduit',
      zoneType: 'CBTC_WIRELESS_CONDUIT',
      supplierName: 'Thales Ground Transportation',
      safetyIntegrityLevel: 'SIL4',
      targetSlT: 4,
      achievedSlA: 2,
      frImplemented: 5,
      openWirelessConduit: true,
      en50159Cat3Crypto: false,
      connectedToNonVitalIt: true,
      unidirectionalDiode: false,
      physicalTamperHardened: false,
      firmwareSha256: sha256Hex('cbtc-radio-ap-v3.1.0-draft'),
      approvalStatus: 'NON_COMPLIANT',
      certificate: null,
      createdAt: nowIso,
    }
  );

  // ISA V-Model Release Gates
  const rel1Cert = signCertificate(state, 'RSIS1', {
    releaseId: 'rel_rhine_isa_2026',
    sucId: suc1.id,
    stage: 'ISA_SECURITY_CASE_SIGN_OFF',
    status: 'APPROVED',
  });

  state.isaReleases.push(
    {
      id: 'rel_rhine_isa_2026',
      sucId: suc1.id,
      assessorBody: suc1.assessorBody,
      stage: 'ISA_SECURITY_CASE_SIGN_OFF',
      title: 'Rhine-Alpine ETCS Baseline 3 R2 ISA Security Case Sign-Off',
      softwareVersion: 'ETCS-B3R2-2026.04',
      criticalFindingsCount: 0,
      highFindingsCount: 0,
      safetyCyberIndependenceVerified: true,
      en50159ConduitTested: true,
      rollbackGoldenImageVerified: true,
      softwareBaselineSha256: sha256Hex('rhine-etcs-b3r2-baseline-2026'),
      status: 'APPROVED',
      certificate: rel1Cert.token,
      approvedAt: nowIso,
      createdAt: nowIso,
    },
    {
      id: 'rel_metro_sat_2026',
      sucId: suc2.id,
      assessorBody: suc2.assessorBody,
      stage: 'TRACKSIDE_SAT_COMMISSIONING',
      title: 'Metro L15 Night-Possession CBTC GoA4 Trackside SAT',
      softwareVersion: 'CBTC-GOA4-2026.09-RC1',
      criticalFindingsCount: 2,
      highFindingsCount: 3,
      safetyCyberIndependenceVerified: false,
      en50159ConduitTested: false,
      rollbackGoldenImageVerified: true,
      softwareBaselineSha256: sha256Hex('metro-l15-cbtc-rc1'),
      status: 'PENDING_APPROVAL',
      certificate: null,
      createdAt: nowIso,
    }
  );

  // Depot/Wayside Maintenance Sessions & Rail OT Patches
  state.maintenanceItems.push(
    {
      id: 'mnt_rhine_depot_01',
      sucId: suc1.id,
      assessorBody: suc1.assessorBody,
      kind: 'DEPOT_DIAGNOSTIC_SESSION',
      supplierName: 'Siemens Mobility Rail',
      summary: 'Authorized depot EVC Eurobalise telemetry download (stabled track 4)',
      trafficControllerAuthorized: true,
      safetyInterlockIsolated: true,
      physicalKeySwitchArmed: true,
      expiresAt: future2h,
      status: 'CLOSED',
      createdAt: nowIso,
    },
    {
      id: 'mnt_metro_patch_overdue',
      sucId: suc2.id,
      assessorBody: suc2.assessorBody,
      kind: 'RAIL_OT_PATCH',
      cveId: 'CVE-2026-41209',
      severity: 'CRITICAL',
      summary: 'Wayside CBTC zone-controller TLS/HMAC downgrade vulnerability',
      detectedAt: past40d,
      status: 'OPEN',
      compensatingControls: '',
      createdAt: past40d,
    }
  );

  // 24h NIS2 Rail CSIRT & 72h ERA/NSA Cyber Incidents
  state.incidents.push({
    id: 'inc_metro_cbtc_spoof',
    sucId: suc2.id,
    assessorBody: suc2.assessorBody,
    category: 'CBTC_WIFI_SPOOFING',
    severity: 'CRITICAL',
    summary: 'Rogue 5.9GHz trackside transmitter injected malformed movement-authority frames near Depot North',
    detectedAt: past30h,
    nis2CsirtNotifiedAt: null,
    eraNsaNotifiedAt: null,
    trainProtectionImpacted: true,
    degradedModeFallbackActive: false,
    status: 'OPEN',
    createdAt: past30h,
  });

  // Signalling & Rolling-Stock OEM Suppliers
  state.oemSuppliers.push(
    {
      id: 'oem_siemens_rail',
      sucId: suc1.id,
      assessorBody: suc1.assessorBody,
      supplierName: 'Siemens Mobility Rail',
      iec62443_4_1CertRef: 'TUV-IEC62443-4-1-ML3-2026-881',
      signedFirmwarePolicy: true,
      psirt72hSla: true,
      depotJumpHostMfa: true,
      status: 'APPROVED',
      createdAt: nowIso,
    },
    {
      id: 'oem_metro_wayside',
      sucId: suc2.id,
      assessorBody: suc2.assessorBody,
      supplierName: 'Thales Ground Transportation',
      iec62443_4_1CertRef: 'BV-IEC62443-4-1-PENDING-2026',
      signedFirmwarePolicy: true,
      psirt72hSla: true,
      depotJumpHostMfa: true,
      status: 'PENDING_APPROVAL',
      createdAt: nowIso,
    }
  );

  // External ISA / NoBo / AsBo Portal Invite (Zero-Leakage Scoped to Rhine-Alpine SuC)
  state.portalInvites.push({
    id: 'inv_tuv_isa_2026',
    code: 'TUV-ISA-2026',
    pinHash: hashSecretPin(DEMO_PORTAL_PIN),
    sucId: suc1.id,
    assessorBody: suc1.assessorBody,
    portalRole: 'ISA_ASSESSOR',
    organization: 'TUV SUD Rail GmbH (Notified Body / ISA)',
    status: 'ACTIVE',
    expiresAt: future90d,
    createdAt: nowIso,
  });

  // Seed 15-Year AES-256-GCM ISA Security Case Vault Record
  storeVaultDocument(
    state,
    {
      sucId: suc1.id,
      assessorBody: suc1.assessorBody,
      artifactType: 'TS50701_ISA_SECURITY_CASE',
      title: 'Rhine-Alpine ETCS L2 CENELEC TS 50701 Full ISA Security Case',
      content: JSON.stringify({
        suc: suc1.name,
        uicEvn: suc1.uicEvn,
        rinfCorridorId: suc1.rinfCorridorId,
        assessorBody: 'TUV_SUD',
        achievedSlA: 4,
        en50159Cat3Verified: true,
      }),
      retentionMonths: 180,
    },
    { id: 'usr_rail_ciso' }
  );

  appendAudit(state, {
    action: 'FACTORY_SEED_INITIALIZED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    assessorScope: 'ALL',
    resourceType: 'system',
    resourceId: 'railsecforge',
    summary: 'Seeded Rhine-Alpine ETCS L2 (PASS) and Metro Line 15 CBTC GoA4 (BLOCKED) CENELEC TS 50701 portfolio',
  });

  return state;
}

module.exports = {
  DEMO_KEYS,
  DEMO_ESIG_PINS,
  DEMO_PORTAL_PIN,
  createInitialState,
};
