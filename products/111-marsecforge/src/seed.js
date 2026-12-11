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
  validateImoNumber,
  validateMmsi,
  classifyVesselScope,
  buildDefaultE26Controls,
} = require('./marsec-engine');
const { storeVaultDocument } = require('./vault-engine');

const DEMO_KEYS = {
  admin: 'msf_admin_demo_key_2026',
  cso: 'msf_cso_demo_key_2026',
  fleetLead: 'msf_fleet_lead_demo_key_2026',
  otEngineer: 'msf_ot_eng_demo_key_2026',
  dnvLiaison: 'msf_dnv_liaison_demo_key_2026',
  auditor: 'msf_auditor_demo_key_2026',
};

const DEMO_ESIG_PINS = {
  admin: '882611',
  cso: '262799',
  fleetLead: '445566',
};

const DEMO_PORTAL_PIN = '774426';

function createInitialState() {
  const now = new Date();
  const isoNow = now.toISOString();
  const futureIso = (days) => new Date(now.getTime() + days * 24 * 3600 * 1000).toISOString();
  const pastIso = (hours) => new Date(now.getTime() - hours * 3600 * 1000).toISOString();

  const state = {
    meta: {
      product: 'MarSecForge',
      version: '1.0.0',
      standards: [
        'IACS UR E26 Rev.1 (Ship Cyber Resilience)',
        'IACS UR E27 Rev.1 (CBS Equipment Cyber Resilience)',
        'IMO MSC-FAL.1/Circ.3 & MSC.428(98) ISM Code',
        'USCG 33 CFR Part 101 Subpart F (MTSA Cyber)',
      ],
      createdAt: isoNow,
    },
    apiKeys: [
      {
        id: 'usr_admin',
        name: 'Fleet Platform Administrator',
        role: 'ADMIN',
        classScope: 'ALL',
        keyHash: sha256Hex(DEMO_KEYS.admin),
        esigPinHash: hashSecretPin(DEMO_ESIG_PINS.admin),
        active: true,
      },
      {
        id: 'usr_cso',
        name: 'Capt. Henrik Solberg (Company Security Officer)',
        role: 'COMPANY_SECURITY_OFFICER',
        classScope: 'ALL',
        keyHash: sha256Hex(DEMO_KEYS.cso),
        esigPinHash: hashSecretPin(DEMO_ESIG_PINS.cso),
        active: true,
      },
      {
        id: 'usr_fleet_lead',
        name: 'Elena Lindqvist (Fleet Cyber Resilience Lead)',
        role: 'FLEET_CYBER_LEAD',
        classScope: 'ALL',
        keyHash: sha256Hex(DEMO_KEYS.fleetLead),
        esigPinHash: hashSecretPin(DEMO_ESIG_PINS.fleetLead),
        active: true,
      },
      {
        id: 'usr_ot_eng',
        name: 'Kenji Takahashi (Shipyard OT Integration Engineer)',
        role: 'SHIPYARD_OT_ENGINEER',
        classScope: 'ALL',
        keyHash: sha256Hex(DEMO_KEYS.otEngineer),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_dnv_liaison',
        name: 'Soren Bakke (DNV Class Survey Liaison)',
        role: 'CLASS_SURVEYOR_LIAISON',
        classScope: 'DNV',
        keyHash: sha256Hex(DEMO_KEYS.dnvLiaison),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_auditor',
        name: 'Maritime External ISM / Class Auditor',
        role: 'AUDITOR',
        classScope: 'ALL',
        keyHash: sha256Hex(DEMO_KEYS.auditor),
        esigPinHash: null,
        active: true,
      },
    ],
    signingKeys: [],
    portalSecret: null,
    revokedJtis: [],
    vessels: [],
    controls: [],
    cbsSystems: [],
    seaTrials: [],
    remoteSessions: [],
    incidents: [],
    oemVendors: [],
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

  // Vessel 1: MV Nordic Aurora (LNG Carrier, DNV, Norway, contracted 2024-09-15 -> Fully Compliant PASS)
  const imo1 = validateImoNumber('IMO 9074729');
  const mmsi1 = validateMmsi('257123450');
  const scope1 = classifyVesselScope({
    vesselType: 'LNG_CARRIER',
    contractDate: '2024-09-15',
    grossTonnage: 118400,
    classSociety: 'DNV',
    flagState: 'NOR',
    autonomousBridge: false,
    vsatStarlinkConnected: true,
    uscgCallsPlanned: true,
    dailyCharterUsd: 82000,
  });

  const vessel1 = {
    id: 'vsl_nordic_aurora',
    name: 'MV Nordic Aurora',
    hullNumber: 'HHI-3401',
    shipyard: 'HD Hyundai Heavy Industries (Ulsan)',
    imoNumber: imo1.normalized,
    mmsi: mmsi1.normalized,
    ...scope1,
    certificate: null,
    createdAt: isoNow,
  };
  vessel1.certificate = signCertificate(state, 'MSVS1', {
    vesselId: vessel1.id,
    imoNumber: vessel1.imoNumber,
    mmsi: vessel1.mmsi,
    classSociety: vessel1.classSociety,
    complianceTier: vessel1.complianceTier,
    approvedBy: 'usr_cso',
    approvedAt: isoNow,
  }).token;
  state.vessels.push(vessel1);
  state.controls.push(...buildDefaultE26Controls(vessel1.id, vessel1.classSociety, 'VERIFIED'));

  // Vessel 2: MV Pacific Meridian (Container Ship, LR, Singapore, contracted 2024-11-20 -> BLOCKED with live blockers)
  const imo2 = validateImoNumber('IMO 9811000');
  const mmsi2 = validateMmsi('563842100');
  const scope2 = classifyVesselScope({
    vesselType: 'CONTAINER_SHIP',
    contractDate: '2024-11-20',
    grossTonnage: 219079,
    classSociety: 'LR',
    flagState: 'SGP',
    autonomousBridge: false,
    vsatStarlinkConnected: true,
    uscgCallsPlanned: true,
    dailyCharterUsd: 58000,
  });

  const vessel2 = {
    id: 'vsl_pacific_meridian',
    name: 'MV Pacific Meridian',
    hullNumber: 'DSME-5518',
    shipyard: 'Hanwha Ocean (Geoje)',
    imoNumber: imo2.normalized,
    mmsi: mmsi2.normalized,
    ...scope2,
    certificate: null,
    createdAt: isoNow,
  };
  state.vessels.push(vessel2);
  const controls2 = buildDefaultE26Controls(vessel2.id, vessel2.classSociety, 'VERIFIED');
  // Leave E26-PR-3 (VSAT remote kill-switch) & E26-RC-1 (offline golden backup) IN_PROGRESS
  for (const c of controls2) {
    if (c.code === 'E26-PR-3' || c.code === 'E26-RC-1') {
      c.status = 'IN_PROGRESS';
      c.evidenceSummary = 'Awaiting Shipyard HAT commissioning test log';
    }
  }
  state.controls.push(...controls2);

  // CBS Systems (IACS UR E27)
  const cbs1 = {
    id: 'cbs_kbridge_ecdis',
    vesselId: vessel1.id,
    classSociety: 'DNV',
    name: 'Kongsberg K-Bridge Integrated ECDIS & Radar',
    systemCategory: 'NAVIGATION_ECDIS',
    oemVendor: 'Kongsberg Maritime AS',
    firmwareVersion: 'v8.4.2-e27',
    firmwareSha256: sha256Hex('kongsberg-kbridge-v8.4.2-e27-golden'),
    untrustedNetworkConnected: true,
    capabilitiesImplemented: 41,
    usbHardened: true,
    sbomAttached: true,
    oemHardeningGuideAttached: true,
    e27ApprovalStatus: 'TYPE_APPROVED',
    certificate: null,
    createdAt: isoNow,
  };
  cbs1.certificate = signCertificate(state, 'MSCB1', {
    cbsId: cbs1.id,
    vesselId: cbs1.vesselId,
    e27ApprovalStatus: cbs1.e27ApprovalStatus,
    capabilitiesImplemented: cbs1.capabilitiesImplemented,
    firmwareSha256: cbs1.firmwareSha256,
    approvedBy: 'usr_cso',
    approvedAt: isoNow,
  }).token;

  const cbs2 = {
    id: 'cbs_wartsila_propulsion',
    vesselId: vessel1.id,
    classSociety: 'DNV',
    name: 'Wartsila Dual-Fuel LNG Propulsion & IAS',
    systemCategory: 'PROPULSION_MACHINERY',
    oemVendor: 'Wartsila Marine Power',
    firmwareVersion: 'v5.11.0-ias',
    firmwareSha256: sha256Hex('wartsila-ias-v5.11.0-golden'),
    untrustedNetworkConnected: false,
    capabilitiesImplemented: 31,
    usbHardened: true,
    sbomAttached: true,
    oemHardeningGuideAttached: true,
    e27ApprovalStatus: 'TYPE_APPROVED',
    certificate: null,
    createdAt: isoNow,
  };
  cbs2.certificate = signCertificate(state, 'MSCB1', {
    cbsId: cbs2.id,
    vesselId: cbs2.vesselId,
    e27ApprovalStatus: cbs2.e27ApprovalStatus,
    capabilitiesImplemented: cbs2.capabilitiesImplemented,
    firmwareSha256: cbs2.firmwareSha256,
    approvedBy: 'usr_cso',
    approvedAt: isoNow,
  }).token;

  const cbs3 = {
    id: 'cbs_meridian_ecdis',
    vesselId: vessel2.id,
    classSociety: 'LR',
    name: 'Furuno FMD-3300 ECDIS Bridge Suite',
    systemCategory: 'NAVIGATION_ECDIS',
    oemVendor: 'Furuno Electric Co.',
    firmwareVersion: 'v4.2.0-rc1',
    firmwareSha256: sha256Hex('furuno-fmd3300-v4.2.0-rc1'),
    untrustedNetworkConnected: true,
    capabilitiesImplemented: 36, // Missing 5 of 41 untrusted-network UR E27 capabilities
    usbHardened: false,
    sbomAttached: true,
    oemHardeningGuideAttached: true,
    e27ApprovalStatus: 'PENDING_SURVEY',
    certificate: null,
    createdAt: isoNow,
  };
  state.cbsSystems.push(cbs1, cbs2, cbs3);

  // Shipyard FAT/HAT/Sea-Trial Records
  const trial1 = {
    id: 'trl_aurora_seatrial',
    vesselId: vessel1.id,
    classSociety: 'DNV',
    stage: 'SEA_TRIAL',
    title: 'MV Nordic Aurora DNV UR E26 Sea-Trial Cyber Resilience Verification',
    criticalFindingsCount: 0,
    highFindingsCount: 0,
    manualFallbackVerified: true,
    networkSegmentationTested: true,
    goldenBackupRestored: true,
    configBaselineSha256: sha256Hex('nordic-aurora-ot-baseline-2026-q4'),
    status: 'APPROVED',
    approvedBy: 'usr_cso',
    approvedAt: isoNow,
    certificate: null,
    createdAt: isoNow,
  };
  trial1.certificate = signCertificate(state, 'MSST1', {
    trialId: trial1.id,
    vesselId: trial1.vesselId,
    stage: trial1.stage,
    configBaselineSha256: trial1.configBaselineSha256,
    approvedBy: 'usr_cso',
    approvedAt: isoNow,
  }).token;

  const trial2 = {
    id: 'trl_meridian_hat',
    vesselId: vessel2.id,
    classSociety: 'LR',
    stage: 'INTEGRATION_HAT',
    title: 'MV Pacific Meridian Shipyard Harbour Acceptance Test (HAT)',
    criticalFindingsCount: 1,
    highFindingsCount: 2,
    manualFallbackVerified: false,
    networkSegmentationTested: true,
    goldenBackupRestored: false,
    configBaselineSha256: sha256Hex('pacific-meridian-hat-draft'),
    status: 'PENDING_APPROVAL',
    approvedBy: null,
    approvedAt: null,
    certificate: null,
    createdAt: isoNow,
  };
  state.seaTrials.push(trial1, trial2);

  // OEM Remote Maintenance & OT Patch Ledger
  state.remoteSessions.push(
    {
      id: 'rm_aurora_01',
      vesselId: vessel1.id,
      classSociety: 'DNV',
      kind: 'REMOTE_SESSION',
      oemVendor: 'Kongsberg Maritime AS',
      targetCbsId: cbs1.id,
      purpose: 'Scheduled ECDIS ENC Chart Loader TLS certificate renewal',
      masterAuthorized: true,
      killSwitchArmed: true,
      expiresAt: futureIso(1),
      status: 'CLOSED',
      certificate: signCertificate(state, 'MSRM1', {
        recordId: 'rm_aurora_01',
        vesselId: vessel1.id,
        kind: 'REMOTE_SESSION',
        approvedBy: 'usr_cso',
        approvedAt: isoNow,
      }).token,
      createdAt: isoNow,
    },
    {
      id: 'rm_meridian_patch01',
      vesselId: vessel2.id,
      classSociety: 'LR',
      kind: 'OT_PATCH',
      cveId: 'CVE-2026-41108',
      severity: 'CRITICAL',
      targetCbsId: cbs3.id,
      summary: 'Critical TCP/IP stack vulnerability in bridge NMEA-2000 gateway',
      detectedAt: pastIso(24 * 35), // 35 days ago -> exceeds 30-day CRITICAL SLA
      dueAt: pastIso(24 * 5),
      compensatingControls: null,
      status: 'OPEN',
      certificate: null,
      createdAt: pastIso(24 * 35),
    }
  );

  // 24h Flag-State / USCG Cyber Incidents
  state.incidents.push({
    id: 'inc_meridian_gnss01',
    vesselId: vessel2.id,
    classSociety: 'LR',
    category: 'GPS_GNSS_SPOOFING',
    severity: 'HIGH',
    status: 'OPEN',
    detectedAt: pastIso(6),
    flagStateNotifiedAt: null,
    classSocietyNotifiedAt: null,
    safetyOfNavigationImpacted: true,
    manualFallbackActivated: true,
    summary: 'Sustained 14-knot GNSS position drift observed approaching Malacca Strait; Bridge switched to Radar/Visual & Gyro dead-reckoning',
    certificate: null,
    createdAt: pastIso(6),
  });

  // Marine OEM Supply-Chain Registry
  state.oemVendors.push(
    {
      id: 'oem_kongsberg',
      vesselId: vessel1.id,
      classSociety: 'DNV',
      vendorName: 'Kongsberg Maritime AS',
      e27TypeApprovalRef: 'DNV-TAE000049K-E27',
      signedFirmwarePolicy: true,
      psirt72hSla: true,
      jumpHostMfaEnforced: true,
      status: 'APPROVED',
      approvedBy: 'usr_cso',
      approvedAt: isoNow,
      certificate: signCertificate(state, 'MSOE1', {
        oemId: 'oem_kongsberg',
        vendorName: 'Kongsberg Maritime AS',
        e27TypeApprovalRef: 'DNV-TAE000049K-E27',
        approvedBy: 'usr_cso',
        approvedAt: isoNow,
      }).token,
      createdAt: isoNow,
    },
    {
      id: 'oem_furuno',
      vesselId: vessel2.id,
      classSociety: 'LR',
      vendorName: 'Furuno Electric Co.',
      e27TypeApprovalRef: 'LR-E27-PENDING-2026',
      signedFirmwarePolicy: true,
      psirt72hSla: true,
      jumpHostMfaEnforced: false,
      status: 'PENDING_REVIEW',
      approvedBy: null,
      approvedAt: null,
      certificate: null,
      createdAt: isoNow,
    }
  );

  // Pre-seeded 15-year AES-256-GCM Class-Survey Vault Evidence
  storeVaultDocument(
    state,
    {
      vesselId: vessel1.id,
      classSociety: 'DNV',
      artifactType: 'IACS_E26_NETWORK_TOPOLOGY_DIAGRAM',
      title: 'MV Nordic Aurora OT/IT Zone-Conduit Topology & Firewall Ruleset (DNV Plan Approval)',
      content: JSON.stringify({
        vessel: vessel1.imoNumber,
        zones: ['ZONE-1-PROPULSION-IAS', 'ZONE-2-BRIDGE-NAV-ECDIS', 'ZONE-3-DMZ-VSAT', 'ZONE-4-CREW-WELFARE'],
        airGapVerified: true,
        surveyorRef: 'DNV-NO-2026-88412',
      }),
      retentionMonths: 180,
    },
    { id: 'usr_cso' }
  );

  // Pre-seeded Zero-Leakage External Portal Invite (Class Surveyor — DNV)
  state.portalInvites.push({
    id: 'inv_dnv_surveyor',
    inviteCode: 'DNV-SURVEY-2026',
    portalRole: 'CLASS_SURVEYOR',
    organization: 'DNV Maritime Cyber Survey Desk',
    classSociety: 'DNV',
    vesselId: vessel1.id,
    pinHash: hashSecretPin(DEMO_PORTAL_PIN),
    status: 'ACTIVE',
    expiresAt: futureIso(90),
    createdBy: 'usr_cso',
    createdAt: isoNow,
  });

  appendAudit(state, {
    action: 'FACTORY_SEED_INITIALIZED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    classScope: 'ALL',
    resourceType: 'fleet',
    resourceId: 'marsecforge',
    summary: 'Initialized MarSecForge IACS UR E26/E27 & IMO MSC-FAL.1/Circ.3 Maritime Cybersecurity Studio',
  });

  return state;
}

module.exports = {
  DEMO_KEYS,
  DEMO_ESIG_PINS,
  DEMO_PORTAL_PIN,
  createInitialState,
};
