'use strict';

const crypto = require('node:crypto');
const {
  hashSecretPin,
  ensureSigningKeys,
  issueSignedCertificate,
  appendAudit,
} = require('./security');
const { buildDefaultControls } = require('./minesec-engine');
const { encryptVaultItem } = require('./vault-engine');

function createSeedState() {
  const now = new Date();
  const isoNow = now.toISOString();
  const nextYear = new Date(now.getTime() + 300 * 24 * 60 * 60 * 1000).toISOString();

  const users = [
    {
      id: 'usr_admin',
      name: 'Elena Vance (Factory Admin)',
      role: 'ADMIN',
      regionScope: 'ALL',
      apiKey: 'msf_admin_key_001',
      esigPinHash: hashSecretPin('999000'),
    },
    {
      id: 'usr_exec_ae',
      name: 'Marcus Sterling (GISTM Accountable Executive)',
      role: 'ACCOUNTABLE_EXECUTIVE',
      regionScope: 'ALL',
      apiKey: 'msf_exec_key_002',
      esigPinHash: hashSecretPin('246810'),
    },
    {
      id: 'usr_rtfe_na',
      name: 'Dr. Priya Nair (Responsible Tailings Facility Engineer)',
      role: 'RESPONSIBLE_TAILINGS_ENGINEER',
      regionScope: 'NA',
      apiKey: 'msf_rtfe_key_003',
      esigPinHash: hashSecretPin('135790'),
    },
    {
      id: 'usr_ot_lead',
      name: 'Carlos Mendoza (Autonomous Fleet OT Security Lead)',
      role: 'OT_FLEET_SECURITY_LEAD',
      regionScope: 'ALL',
      apiKey: 'msf_ot_key_004',
      esigPinHash: hashSecretPin('112233'),
    },
    {
      id: 'usr_site_eng',
      name: 'Liam O-Connor (Nevada Site Engineer)',
      role: 'MINE_SITE_ENGINEER',
      regionScope: 'NA',
      apiKey: 'msf_eng_key_005',
      esigPinHash: hashSecretPin('445566'),
    },
    {
      id: 'usr_auditor',
      name: 'Hannah Lindqvist (ITRB / MSHA External Auditor)',
      role: 'AUDITOR',
      regionScope: 'ALL',
      apiKey: 'msf_auditor_key_006',
      esigPinHash: hashSecretPin('778899'),
    },
  ];

  const passControls = buildDefaultControls().map((c) => ({
    ...c,
    status: 'PASS',
    evidenceRef: `EVD-2026-${c.code}`,
    updatedAt: isoNow,
    updatedBy: 'usr_rtfe_na',
  }));

  const blockedControls = buildDefaultControls().map((c) => ({
    ...c,
    status: c.code === 'IEC62443-AHS' || c.code === 'GISTM-P7' ? 'FAIL' : 'PASS',
    evidenceRef: c.code === 'IEC62443-AHS' || c.code === 'GISTM-P7' ? null : `EVD-2026-${c.code}`,
    updatedAt: isoNow,
    updatedBy: 'usr_ot_lead',
  }));

  const state = {
    meta: {
      product: 'MineSecForge',
      version: '1.0.0',
      hmacSecret: crypto.randomBytes(32).toString('hex'),
      createdAt: isoNow,
    },
    users,
    signingKeys: [],
    vaultKeyring: [],
    vaultItems: [],
    sites: [
      {
        id: 'site_nevada_gold_tsf1',
        name: 'Sierra Ridge Gold Complex — North TSF #1',
        mshaMineId: '26-01942',
        tsfId: 'TSF-US-0288',
        gistmClass: 'EXTREME',
        commodity: 'GOLD',
        region: 'NA',
        eorFirm: 'Klohn Crippen Berger Geotechnical LLP',
        itrbActive: true,
        dailyOreRevenueCents: '185000000', // $1,850,000/day
        frozen: false,
        freezeReason: null,
        controls: passControls,
        certification: null,
        createdBy: 'usr_site_eng',
        createdAt: isoNow,
      },
      {
        id: 'site_atacama_lithium_tsf2',
        name: 'Salar Norte Copper-Lithium Mine — West Impoundment #2',
        mshaMineId: '02-00418',
        tsfId: 'TSF-CL-0104',
        gistmClass: 'VERY_HIGH',
        commodity: 'COPPER',
        region: 'LATAM',
        eorFirm: 'SRK Consulting Mining Engineers',
        itrbActive: true,
        dailyOreRevenueCents: '240000000', // $2,400,000/day
        frozen: false,
        freezeReason: null,
        controls: blockedControls,
        certification: null,
        createdBy: 'usr_ot_lead',
        createdAt: isoNow,
      },
    ],
    fleetZones: [
      {
        id: 'fleet_nv_cat797',
        siteId: 'site_nevada_gold_tsf1',
        ahsFleetId: 'AHS-CAT-7974',
        oemVendor: 'Caterpillar MineStar Command',
        truckCount: 42,
        slTarget: 3,
        slAchieved: 3,
        aStopAirGapped: true,
        remoteOverrideDisabled: true,
        itOtDmzEnforced: true,
        firmwareSigned: true,
        status: 'APPROVED',
        createdBy: 'usr_site_eng',
        approvedBy: 'usr_exec_ae',
        approvedAt: isoNow,
        certificate: null,
        createdAt: isoNow,
      },
      {
        id: 'fleet_cl_kom930',
        siteId: 'site_atacama_lithium_tsf2',
        ahsFleetId: 'AHS-KOM-9301',
        oemVendor: 'Komatsu FrontRunner AHS',
        truckCount: 28,
        slTarget: 3,
        slAchieved: 2,
        aStopAirGapped: false,
        remoteOverrideDisabled: false,
        itOtDmzEnforced: true,
        firmwareSigned: true,
        status: 'PENDING_APPROVAL',
        createdBy: 'usr_ot_lead',
        approvedBy: null,
        approvedAt: null,
        certificate: null,
        createdAt: isoNow,
      },
    ],
    telemetryChecks: [
      {
        id: 'tel_nv_vwp01',
        siteId: 'site_nevada_gold_tsf1',
        sensorId: 'VWP-NORTH-EMB-014',
        sensorType: 'VWP',
        readingValue: 182.4,
        amberThreshold: 240,
        redThreshold: 295,
        tarpLevel: 'GREEN',
        sensorSignatureValid: true,
        flatlineDetected: false,
        status: 'APPROVED',
        createdBy: 'usr_site_eng',
        approvedBy: 'usr_rtfe_na',
        approvedAt: isoNow,
        certificate: null,
        recordedAt: isoNow,
      },
      {
        id: 'tel_cl_vwp09',
        siteId: 'site_atacama_lithium_tsf2',
        sensorId: 'VWP-WEST-CREST-009',
        sensorType: 'VWP',
        readingValue: 312.8,
        amberThreshold: 250,
        redThreshold: 300,
        tarpLevel: 'RED',
        sensorSignatureValid: true,
        flatlineDetected: false,
        status: 'PENDING_APPROVAL',
        createdBy: 'usr_ot_lead',
        approvedBy: null,
        approvedAt: null,
        certificate: null,
        recordedAt: isoNow,
      },
    ],
    audits: [
      {
        id: 'aud_nv_dsr2026',
        siteId: 'site_nevada_gold_tsf1',
        auditType: 'GISTM_DSR_AND_IEC62443',
        auditorFirm: 'Klohn Crippen Berger & ITRB Panel',
        openCriticalFindings: 0,
        safetyFactorVerified: 1.62,
        nextDueAt: nextYear,
        status: 'APPROVED',
        createdBy: 'usr_site_eng',
        approvedBy: 'usr_exec_ae',
        approvedAt: isoNow,
        certificate: null,
        createdAt: isoNow,
      },
    ],
    incidents: [],
    vendors: [
      {
        id: 'vnd_nv_kcb',
        siteId: 'site_nevada_gold_tsf1',
        vendorName: 'Klohn Crippen Berger Geotechnical LLP',
        roleType: 'ENGINEER_OF_RECORD',
        iec62443Certified: true,
        uncontrolledRemoteAccess: false,
        status: 'APPROVED',
        createdBy: 'usr_site_eng',
        approvedBy: 'usr_exec_ae',
        approvedAt: isoNow,
        certificate: null,
        createdAt: isoNow,
      },
    ],
    waivers: [],
    portalLinks: [
      {
        id: 'plink_nv_eor',
        siteId: 'site_nevada_gold_tsf1',
        label: 'EoR & MSHA District Inspector Conformance Portal',
        audience: 'EOR_AND_REGULATOR',
        pinHash: hashSecretPin('842619'),
        active: true,
        createdBy: 'usr_exec_ae',
        createdAt: isoNow,
      },
    ],
    revokedPortalJtis: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
  };

  ensureSigningKeys(state);

  // Issue Ed25519 certificates for approved Nevada seed artifacts
  state.fleetZones[0].certificate = issueSignedCertificate(state, 'MSFL1', {
    zoneId: state.fleetZones[0].id,
    siteId: state.fleetZones[0].siteId,
    ahsFleetId: state.fleetZones[0].ahsFleetId,
    slTarget: 3,
    slAchieved: 3,
    aStopAirGapped: true,
    remoteOverrideDisabled: true,
    approvedBy: 'usr_exec_ae',
  });

  state.telemetryChecks[0].certificate = issueSignedCertificate(state, 'MSTL1', {
    checkId: state.telemetryChecks[0].id,
    siteId: state.telemetryChecks[0].siteId,
    sensorId: state.telemetryChecks[0].sensorId,
    tarpLevel: 'GREEN',
    readingValue: 182.4,
    approvedBy: 'usr_rtfe_na',
  });

  state.audits[0].certificate = issueSignedCertificate(state, 'MSAU1', {
    auditId: state.audits[0].id,
    siteId: state.audits[0].siteId,
    auditType: state.audits[0].auditType,
    openCriticalFindings: 0,
    safetyFactorVerified: 1.62,
    approvedBy: 'usr_exec_ae',
  });

  state.vendors[0].certificate = issueSignedCertificate(state, 'MSVN1', {
    vendorId: state.vendors[0].id,
    siteId: state.vendors[0].siteId,
    vendorName: state.vendors[0].vendorName,
    roleType: state.vendors[0].roleType,
    approvedBy: 'usr_exec_ae',
  });

  state.sites[0].certification = issueSignedCertificate(state, 'MSST1', {
    siteId: state.sites[0].id,
    mshaMineId: state.sites[0].mshaMineId,
    tsfId: state.sites[0].tsfId,
    gistmClass: state.sites[0].gistmClass,
    readinessScore: 100,
    certifiedBy: 'usr_exec_ae',
  });

  encryptVaultItem(state, {
    siteId: 'site_nevada_gold_tsf1',
    title: '2026 Annual Dam Safety Review (DSR) & Piezometer Baseline Packet',
    category: 'EOR_DSR_REPORT',
    classification: 'EOR_CONFIDENTIAL',
    content: JSON.stringify({
      tsfId: 'TSF-US-0288',
      factorOfSafety: 1.62,
      freeboardMeters: 4.8,
      eorSigned: true,
    }),
    actor: users[1],
  });

  appendAudit(state, users[0], 'FACTORY_SEED_INITIALIZED', 'SYSTEM', 'minesecforge', {
    sites: state.sites.length,
    fleetZones: state.fleetZones.length,
  });

  return state;
}

module.exports = { createSeedState };
