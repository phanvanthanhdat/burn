'use strict';

const {
  sha256Hex,
  hashSecretPin,
  ensureSigningKeys,
  ensurePortalSecret,
  signCertificate,
  appendAudit,
} = require('./security');
const { MANDATORY_CONTROLS, evaluateEvIncidentDeadlines } = require('./evsec-engine');
const { ensureVaultKeys, storeVaultDocument } = require('./vault-engine');

const DEFAULT_API_KEYS = [
  {
    id: 'usr_admin',
    name: 'Alex Rivera (Global EV Grid Security Admin)',
    role: 'ADMIN',
    regionScope: 'ALL',
    plainKey: 'evf_admin_dev_key_123',
    esigPin: '123001',
  },
  {
    id: 'usr_cpo_dir',
    name: 'Hannah Lindqvist (CPO Security & NEVI Director)',
    role: 'CPO_SECURITY_DIRECTOR',
    regionScope: 'ALL',
    plainKey: 'evf_cpo_dev_key_123',
    esigPin: '123002',
  },
  {
    id: 'usr_pki_off',
    name: 'Mateo Alvarez (ISO 15118 PKI & V2G Grid Officer)',
    role: 'PKI_GRID_OFFICER',
    regionScope: 'ALL',
    plainKey: 'evf_pki_dev_key_123',
    esigPin: '123003',
  },
  {
    id: 'usr_ocpp_eng',
    name: 'Chloe Park (OCPP 2.0.1 CSMS & Firmware Engineer)',
    role: 'OCPP_CSMS_ENGINEER',
    regionScope: 'ALL',
    plainKey: 'evf_ocpp_dev_key_123',
    esigPin: '123004',
  },
  {
    id: 'usr_nevi_liaison',
    name: 'Jordan Brooks (US NEVI 23 CFR 680 Regional Liaison)',
    role: 'NEVI_REGIONAL_LIAISON',
    regionScope: 'US_NEVI_23CFR680',
    plainKey: 'evf_nevi_dev_key_123',
    esigPin: '123005',
  },
  {
    id: 'usr_auditor',
    name: 'Inspector Lukas Weber (AFIR / NEVI Read-Only Auditor)',
    role: 'AUDITOR',
    regionScope: 'ALL',
    plainKey: 'evf_auditor_dev_key_123',
    esigPin: '123006',
  },
];

function createInitialState() {
  const now = new Date().toISOString();
  const state = {
    meta: {
      product: 'EVSecForge',
      version: '1.0.0',
      createdAt: now,
    },
    governance: {
      globalFreeze: false,
      freezeReason: null,
      frozenAt: null,
      frozenBy: null,
      lastRadarRunAt: null,
      lastRadarCert: null,
    },
    apiKeys: DEFAULT_API_KEYS.map((k) => ({
      id: k.id,
      name: k.name,
      role: k.role,
      regionScope: k.regionScope,
      keyHash: sha256Hex(k.plainKey),
      esigPinHash: hashSecretPin(k.esigPin),
      active: true,
    })),
    signingKeys: [],
    portalSecret: null,
    revokedJtis: [],
    portalInvites: [],
    portalQuestions: [],
    stations: [],
    controls: [],
    evseAssets: [],
    audits: [],
    firmwarePki: [],
    incidents: [],
    vendors: [],
    waivers: [],
    webhooks: [],
    webhookDeliveries: [],
    vault: null,
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);
  ensureVaultKeys(state);

  const stUs = {
    id: 'st_us_nevi_01',
    name: 'I-5 California NEVI 350kW Fast-Charge & V2G Plaza (Harris Ranch)',
    stationRegistryId: 'NEVI-CA-I5-0412',
    evRegion: 'US_NEVI_23CFR680',
    evDomain: 'HIGHWAY_DCFC_CORRIDOR',
    chargerTier: 'DCFC_350KW',
    cpoOperatorId: 'US*EVC',
    dailyChargingRevenueCents: '2200000',
    estimatedOutageDays: 4,
    neviGrantAtRiskCents: '40000000',
    annualRevenueCents: '45000000000',
    status: 'CERTIFIED',
    createdBy: 'usr_ocpp_eng',
    certifiedBy: 'usr_cpo_dir',
    certifiedAt: now,
    createdAt: now,
  };
  stUs.certificate = signCertificate(state, 'EVST1', {
    stationId: stUs.id,
    stationRegistryId: stUs.stationRegistryId,
    evRegion: stUs.evRegion,
    chargerTier: stUs.chargerTier,
    certifiedBy: 'usr_cpo_dir',
    signatureMeaning: 'EV_STATION_AFIR_NEVI_CERTIFIED',
    certifiedAt: now,
  });

  const stEu = {
    id: 'st_eu_afir_02',
    name: 'Autobahn A9 Munich Megawatt Truck MCS & Plug&Charge Hub (DE)',
    stationRegistryId: 'AFIR-DE-MUN0421',
    evRegion: 'EU_AFIR_NIS2_ENERGY',
    evDomain: 'MEGAWATT_TRUCK_MCS',
    chargerTier: 'MCS_1MW',
    cpoOperatorId: 'DE*ION',
    dailyChargingRevenueCents: '3500000',
    estimatedOutageDays: 3,
    neviGrantAtRiskCents: '30000000',
    annualRevenueCents: '80000000000',
    status: 'CERTIFIED',
    createdBy: 'usr_ocpp_eng',
    certifiedBy: 'usr_pki_off',
    certifiedAt: now,
    createdAt: now,
  };
  stEu.certificate = signCertificate(state, 'EVST1', {
    stationId: stEu.id,
    stationRegistryId: stEu.stationRegistryId,
    evRegion: stEu.evRegion,
    chargerTier: stEu.chargerTier,
    certifiedBy: 'usr_pki_off',
    signatureMeaning: 'EV_STATION_AFIR_NEVI_CERTIFIED',
    certifiedAt: now,
  });

  state.stations.push(stUs, stEu);

  for (const st of [stUs, stEu]) {
    for (const def of MANDATORY_CONTROLS) {
      state.controls.push({
        id: `ctrl_${st.id}_${def.code}`,
        stationId: st.id,
        evRegion: st.evRegion,
        code: def.code,
        pillar: def.pillar,
        title: def.title,
        clause: def.clause,
        nonWaivable: def.nonWaivable,
        status: 'IMPLEMENTED',
        evidenceNote: 'Verified against ISO 15118-20 / OCPP 2.0.1 Profile 3 / NEVI-AFIR baseline',
        updatedBy: 'usr_cpo_dir',
        updatedAt: now,
      });
    }
  }

  const evseUs = {
    id: 'evse_us_01',
    stationId: stUs.id,
    evRegion: stUs.evRegion,
    evseId: 'US*EVC*E104209*1',
    name: 'Alpitronic HYC400 Stall #1 (Plug&Charge + mTLS)',
    ocppSecurityProfile: 3,
    tlsVersion: 'TLSv1.3',
    iso15118PkiValid: true,
    ocspStaplingEnabled: true,
    tpm2HsmEnabled: true,
    signedFirmwareBootVerified: true,
    tamperSwitchSealed: true,
    paymentTerminalAntiSkimVerified: true,
    uptimeBps: 9915,
    unpatchedCriticalCveCount: 0,
    certDaysRemaining: 240,
    status: 'APPROVED',
    createdBy: 'usr_ocpp_eng',
    approvedBy: 'usr_cpo_dir',
    approvedAt: now,
    createdAt: now,
  };
  evseUs.certificate = signCertificate(state, 'EVSE1', {
    assetId: evseUs.id,
    stationId: stUs.id,
    evseId: evseUs.evseId,
    ocppSecurityProfile: 3,
    iso15118PkiValid: true,
    approvedBy: 'usr_cpo_dir',
    signatureMeaning: 'EVSE_OCPP3_PKI_APPROVED',
    approvedAt: now,
  });

  const evseEu = {
    id: 'evse_eu_01',
    stationId: stEu.id,
    evRegion: stEu.evRegion,
    evseId: 'DE*ION*E882104*2',
    name: 'ABB Terra MCS 1.2MW Heavy-Duty Bay #2 (ISO 15118-20)',
    ocppSecurityProfile: 3,
    tlsVersion: 'TLSv1.3',
    iso15118PkiValid: true,
    ocspStaplingEnabled: true,
    tpm2HsmEnabled: true,
    signedFirmwareBootVerified: true,
    tamperSwitchSealed: true,
    paymentTerminalAntiSkimVerified: true,
    uptimeBps: 9890,
    unpatchedCriticalCveCount: 0,
    certDaysRemaining: 190,
    status: 'APPROVED',
    createdBy: 'usr_ocpp_eng',
    approvedBy: 'usr_pki_off',
    approvedAt: now,
    createdAt: now,
  };
  evseEu.certificate = signCertificate(state, 'EVSE1', {
    assetId: evseEu.id,
    stationId: stEu.id,
    evseId: evseEu.evseId,
    ocppSecurityProfile: 3,
    iso15118PkiValid: true,
    approvedBy: 'usr_pki_off',
    signatureMeaning: 'EVSE_OCPP3_PKI_APPROVED',
    approvedAt: now,
  });
  state.evseAssets.push(evseUs, evseEu);

  const auditUs = {
    id: 'ev_audit_us_01',
    stationId: stUs.id,
    evRegion: stUs.evRegion,
    auditType: 'OCPP_PENETRATION_TEST',
    title: 'FY2026 NEVI Corridor OCPP 2.0.1 mTLS & EMV Anti-Skimming Audit',
    conductedWithinDays: 35,
    mtlsDowngradeTestBlocked: true,
    canBusIsolationVerified: true,
    v2gRampLimiterTested: true,
    skimmingInspectionPassed: true,
    openCriticalFindings: 0,
    status: 'APPROVED',
    createdBy: 'usr_ocpp_eng',
    approvedBy: 'usr_cpo_dir',
    approvedAt: now,
    createdAt: now,
  };
  auditUs.certificate = signCertificate(state, 'EVAU1', {
    auditId: auditUs.id,
    stationId: stUs.id,
    auditType: auditUs.auditType,
    approvedBy: 'usr_cpo_dir',
    signatureMeaning: 'EV_PENTEST_TAMPER_AUDIT_APPROVED',
    approvedAt: now,
  });

  const auditEu = {
    id: 'ev_audit_eu_01',
    stationId: stEu.id,
    evRegion: stEu.evRegion,
    auditType: 'ISO15118_PKI_AUDIT',
    title: 'FY2026 EU AFIR / NIS2 MCS Charger PKI & V2G Ramp Audit',
    conductedWithinDays: 50,
    mtlsDowngradeTestBlocked: true,
    canBusIsolationVerified: true,
    v2gRampLimiterTested: true,
    skimmingInspectionPassed: true,
    openCriticalFindings: 0,
    status: 'APPROVED',
    createdBy: 'usr_ocpp_eng',
    approvedBy: 'usr_pki_off',
    approvedAt: now,
    createdAt: now,
  };
  auditEu.certificate = signCertificate(state, 'EVAU1', {
    auditId: auditEu.id,
    stationId: stEu.id,
    auditType: auditEu.auditType,
    approvedBy: 'usr_pki_off',
    signatureMeaning: 'EV_PENTEST_TAMPER_AUDIT_APPROVED',
    approvedAt: now,
  });
  state.audits.push(auditUs, auditEu);

  const fwUs = {
    id: 'ev_fw_us_01',
    stationId: stUs.id,
    evRegion: stUs.evRegion,
    recordType: 'SIGNED_FIRMWARE_OTA',
    title: 'HYC400 Signed Firmware v4.8.2 (TLS 1.3 + OCSP Staple Hardening)',
    firmwareVersion: '4.8.2-signed',
    signatureVerified: true,
    secureBootCompatible: true,
    rollbackImageVerified: true,
    cveSeverity: 'CRITICAL',
    patchAgeDays: 6,
    canaryRolloutPct: 10,
    offlineAvEngines: 3,
    status: 'APPROVED',
    createdBy: 'usr_ocpp_eng',
    approvedBy: 'usr_cpo_dir',
    approvedAt: now,
    createdAt: now,
  };
  fwUs.certificate = signCertificate(state, 'EVFW1', {
    recordId: fwUs.id,
    stationId: stUs.id,
    recordType: fwUs.recordType,
    approvedBy: 'usr_cpo_dir',
    signatureMeaning: 'SIGNED_FIRMWARE_PKI_APPROVED',
    approvedAt: now,
  });

  const pkiEu = {
    id: 'ev_fw_eu_01',
    stationId: stEu.id,
    evRegion: stEu.evRegion,
    recordType: 'PKI_CERT_ROTATION',
    title: 'ISO 15118-20 CPO Sub-CA Annual ECDSA-P384 Ceremony',
    keyAlgorithm: 'ECDSA_P384',
    validityDays: 365,
    certChainValidated: true,
    ocspResponderReachable: true,
    dualControlCeremonyWitnessed: true,
    status: 'APPROVED',
    createdBy: 'usr_ocpp_eng',
    approvedBy: 'usr_pki_off',
    approvedAt: now,
    createdAt: now,
  };
  pkiEu.certificate = signCertificate(state, 'EVFW1', {
    recordId: pkiEu.id,
    stationId: stEu.id,
    recordType: pkiEu.recordType,
    approvedBy: 'usr_pki_off',
    signatureMeaning: 'SIGNED_FIRMWARE_PKI_APPROVED',
    approvedAt: now,
  });
  state.firmwarePki.push(fwUs, pkiEu);

  const vendorUs = {
    id: 'ev_vnd_us_01',
    stationId: stUs.id,
    evRegion: stUs.evRegion,
    name: 'Alpitronic & Hubject V2G Root PKI Partner',
    category: 'CHARGER_OEM_PKI_PARTNER',
    ocpp3Certified: true,
    iso15118Compliant: true,
    signedFirmwareSbomProvided: true,
    status: 'APPROVED',
    createdBy: 'usr_ocpp_eng',
    approvedBy: 'usr_cpo_dir',
    approvedAt: now,
    createdAt: now,
  };
  vendorUs.certificate = signCertificate(state, 'EVVN1', {
    vendorId: vendorUs.id,
    stationId: stUs.id,
    category: vendorUs.category,
    approvedBy: 'usr_cpo_dir',
    signatureMeaning: 'CHARGER_OEM_EMSP_APPROVED',
    approvedAt: now,
  });
  state.vendors.push(vendorUs);

  storeVaultDocument(
    state,
    {
      stationId: stUs.id,
      evRegion: stUs.evRegion,
      artifactType: 'ISO15118_V2G_ROOT_CEREMONY_LOG',
      title: 'FY2026 ISO 15118-20 CPO Sub-CA & NEVI 97% Uptime Evidence Bundle',
      content: JSON.stringify({
        stationRegistryId: stUs.stationRegistryId,
        evseId: evseUs.evseId,
        uptimeBps: 9915,
        ocppProfile: 3,
      }),
      retentionMonths: 120,
      legalHold: false,
    },
    { id: 'usr_cpo_dir' }
  );

  const closedInc = {
    id: 'ev_inc_hist_01',
    stationId: stUs.id,
    evRegion: stUs.evRegion,
    incidentType: 'NEVI_UPTIME_SLA_BREACH',
    title: 'Historical Liquid-Cooled Cable Thermal Fault (Restored in 3h)',
    detectedAt: now,
    regulatorNotifiedAt: now,
    status: 'CLOSED',
    resolutionNote: 'Replaced cable sensor; station returned to 99.15% rolling NEVI uptime.',
    createdBy: 'usr_ocpp_eng',
    closedBy: 'usr_cpo_dir',
    closedAt: now,
    ...evaluateEvIncidentDeadlines({ incidentType: 'NEVI_UPTIME_SLA_BREACH', detectedAt: now }),
  };
  closedInc.certificate = signCertificate(state, 'EVIN1', {
    incidentId: closedInc.id,
    stationId: stUs.id,
    incidentType: closedInc.incidentType,
    closedBy: 'usr_cpo_dir',
    signatureMeaning: 'GRID_CYBER_INCIDENT_CLOSED',
    closedAt: now,
  });
  state.incidents.push(closedInc);

  appendAudit(state, {
    action: 'FACTORY_SEED_INITIALIZED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    regionScope: 'ALL',
    resourceType: 'system',
    resourceId: 'evsecforge',
    summary: 'Initialized EVSecForge ISO 15118-20, OCPP 2.0.1 Profile 3 & NEVI/AFIR baseline',
  });

  return state;
}

module.exports = {
  DEFAULT_API_KEYS,
  createInitialState,
};
