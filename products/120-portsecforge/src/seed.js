'use strict';

const {
  sha256Hex,
  hashSecretPin,
  ensureSigningKeys,
  ensurePortalSecret,
  signCertificate,
  appendAudit,
} = require('./security');
const { classifyTerminalScope, buildBaselineControls } = require('./portsec-engine');
const { storeVaultDocument } = require('./vault-engine');

function createSeedState() {
  const now = new Date();
  const nowIso = now.toISOString();
  const twoDaysAgo = new Date(now.getTime() - 2 * 24 * 3600 * 1000).toISOString();
  const fortyFiveDaysAgo = new Date(now.getTime() - 45 * 24 * 3600 * 1000).toISOString();

  const state = {
    meta: {
      product: 'PortSecForge',
      version: '1.0.0',
      standards: [
        'USCG 33 CFR Part 101 Subpart F',
        'USCG MARSEC Directive 105-4',
        'USCG MTSA 33 CFR Part 105',
        'IMO ISPS Code',
        'EU NIS2 Maritime',
      ],
      createdAt: nowIso,
    },
    apiKeys: [
      {
        id: 'usr_cyso_director',
        name: 'Capt. Elena Vance (Port CySO Director)',
        role: 'PORT_CYSO_DIRECTOR',
        regionScope: 'ALL',
        keyHash: sha256Hex('psf_cyso_demo_key_2026'),
        esigPinHash: hashSecretPin('105411'),
        active: true,
      },
      {
        id: 'usr_fso_manager',
        name: 'Marcus Chen (Facility Security Officer)',
        role: 'FACILITY_SECURITY_OFFICER',
        regionScope: 'ALL',
        keyHash: sha256Hex('psf_fso_demo_key_2026'),
        esigPinHash: hashSecretPin('101650'),
        active: true,
      },
      {
        id: 'usr_ot_engineer',
        name: 'Devon Alvarez (Principal Crane & TOS OT Engineer)',
        role: 'CRANE_TOS_OT_ENGINEER',
        regionScope: 'ALL',
        keyHash: sha256Hex('psf_ot_eng_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_pac_liaison',
        name: 'Lt. Cmdr. Hannah Park (USCG Pacific Area Liaison)',
        role: 'COTP_REGIONAL_LIAISON',
        regionScope: 'USCG_PACIFIC_AREA',
        keyHash: sha256Hex('psf_pac_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_auditor',
        name: 'Arthur Sterling (Independent MTSA / ISPS Auditor)',
        role: 'AUDITOR',
        regionScope: 'ALL',
        keyHash: sha256Hex('psf_auditor_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
    ],
    signingKeys: [],
    portalSecret: null,
    revokedJtis: [],
    terminals: [],
    controls: [],
    otAssets: [],
    cspAudits: [],
    remotePatchItems: [],
    incidents: [],
    craneVendors: [],
    waivers: [],
    freezes: [],
    radarRuns: [],
    lastRadarRunAt: null,
    vault: null,
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);

  // Terminal 1: Compliant USCG Pacific Area Deepwater Container Terminal (PASS)
  const laxScope = classifyTerminalScope({
    terminalDomain: 'CONTAINER_DEEPWATER_TERMINAL',
    portRegion: 'USCG_PACIFIC_AREA',
    activeBerths: 6,
    stsCraneCount: 14,
    foreignManufacturedCranes: 8,
    annualTeuThroughput: 1850000,
  });
  const termLax = {
    id: 'term_uslax_pier400_01',
    name: 'Port of Los Angeles — Pier 400 Container Terminal',
    unLocode: 'USLAX',
    imoGisisId: 'USLAX-0001',
    uscgFspId: 'MTSA-FSP-2026-0400',
    cysoName: 'Capt. Elena Vance',
    dailyBerthDemurrageUsd: 210000,
    ...laxScope,
    createdBy: 'usr_cyso_director',
    createdAt: twoDaysAgo,
  };
  state.terminals.push(termLax);

  const laxControls = buildBaselineControls(termLax.id, termLax.portRegion).map((c) => ({
    ...c,
    status: 'VERIFIED',
    evidenceRef: `USCG-CSP-LAX-${c.code}`,
  }));
  state.controls.push(...laxControls);

  const laxCranePayload = {
    assetId: 'ot_lax_sts_01',
    terminalId: termLax.id,
    name: 'STS Super Post-Panamax Crane #04 (ZPMC Isolated)',
    assetClass: 'STS_SHIP_TO_SHORE_CRANE',
    approvedAt: twoDaysAgo,
  };
  const laxCraneCert = signCertificate(state, 'PTOT1', laxCranePayload);
  state.otAssets.push({
    id: 'ot_lax_sts_01',
    terminalId: termLax.id,
    portRegion: termLax.portRegion,
    name: 'STS Super Post-Panamax Crane #04 (ZPMC Isolated)',
    assetClass: 'STS_SHIP_TO_SHORE_CRANE',
    vendorName: 'Pacific Crane Controls US',
    foreignManufacturedCrane: true,
    cellularModemIsolated: true,
    oemRemoteAccessDisabled: true,
    otVlanSegmented: true,
    mfaEnforced: true,
    plcRunSwitchLocked: true,
    usbPortsLocked: true,
    firmwareSha256: sha256Hex('lax-sts04-plc-v4.8.2-golden'),
    approvalStatus: 'APPROVED',
    certificate: laxCraneCert.token,
    createdBy: 'usr_ot_engineer',
    approvedBy: 'usr_cyso_director',
    createdAt: twoDaysAgo,
    approvedAt: twoDaysAgo,
  });

  const laxAuditCert = signCertificate(state, 'PTAU1', {
    auditId: 'aud_lax_2026_q4',
    terminalId: termLax.id,
    stage: 'MARSEC_105_4_CRANE_INSPECTION',
    approvedAt: twoDaysAgo,
  });
  state.cspAudits.push({
    id: 'aud_lax_2026_q4',
    terminalId: termLax.id,
    portRegion: termLax.portRegion,
    stage: 'MARSEC_105_4_CRANE_INSPECTION',
    title: 'USCG COTP Sector LA-LB MARSEC 105-4 & Biannual Cyber Drill Audit',
    unmanagedCraneModems: 0,
    mfaCoveragePct: 100,
    otAssetInventoryCoveragePct: 100,
    logRetentionMonths: 36,
    criticalFindingsOpen: 0,
    manualBerthGateFallbackVerified: true,
    offlineGoldenBackupSha256: sha256Hex('lax-tos-plc-golden-backup-2026'),
    approvalStatus: 'APPROVED',
    certificate: laxAuditCert.token,
    createdBy: 'usr_ot_engineer',
    approvedBy: 'usr_fso_manager',
    createdAt: twoDaysAgo,
    approvedAt: twoDaysAgo,
  });

  const laxVendorCert = signCertificate(state, 'PTVN1', {
    vendorId: 'vnd_pacific_crane_01',
    terminalId: termLax.id,
    vendorName: 'Pacific Crane Controls US',
    approvedAt: twoDaysAgo,
  });
  state.craneVendors.push({
    id: 'vnd_pacific_crane_01',
    terminalId: termLax.id,
    portRegion: termLax.portRegion,
    vendorName: 'Pacific Crane Controls US',
    suppliesStsCranes: true,
    marsec1054Attested: true,
    signedFirmwareSbom: true,
    noBackdoorModemCertified: true,
    status: 'APPROVED',
    certificate: laxVendorCert.token,
    createdBy: 'usr_ot_engineer',
    approvedBy: 'usr_cyso_director',
    createdAt: twoDaysAgo,
    approvedAt: twoDaysAgo,
  });

  // Terminal 2: Blocked USCG Atlantic/Gulf Terminal (BLOCKED — Unisolated Foreign STS Crane Modem + Overdue KEV Patch)
  const savScope = classifyTerminalScope({
    terminalDomain: 'AUTOMATED_CRANE_TOS_OPERATIONS',
    portRegion: 'USCG_ATLANTIC_GULF',
    activeBerths: 5,
    stsCraneCount: 10,
    foreignManufacturedCranes: 6,
    annualTeuThroughput: 1200000,
  });
  const termSav = {
    id: 'term_ussav_garden_02',
    name: 'Port of Savannah — Garden City Container Terminal',
    unLocode: 'USSAV',
    imoGisisId: 'USSAV-0002',
    uscgFspId: 'MTSA-FSP-2026-0812',
    cysoName: 'Marcus Chen',
    dailyBerthDemurrageUsd: 185000,
    ...savScope,
    createdBy: 'usr_fso_manager',
    createdAt: twoDaysAgo,
  };
  state.terminals.push(termSav);

  const savControls = buildBaselineControls(termSav.id, termSav.portRegion).map((c) => ({
    ...c,
    status: c.code === 'PORT-CRN-1' || c.code === 'PORT-PAT-1' ? 'IN_PROGRESS' : 'VERIFIED',
    evidenceRef: c.code === 'PORT-CRN-1' || c.code === 'PORT-PAT-1' ? '' : `USCG-CSP-SAV-${c.code}`,
  }));
  state.controls.push(...savControls);

  state.otAssets.push({
    id: 'ot_sav_sts_09',
    terminalId: termSav.id,
    portRegion: termSav.portRegion,
    name: 'STS Crane #09 (Unisolated Cellular Telemetry Modem)',
    assetClass: 'STS_SHIP_TO_SHORE_CRANE',
    vendorName: 'Harbor Crane Automation Ltd',
    foreignManufacturedCrane: true,
    cellularModemIsolated: false,
    oemRemoteAccessDisabled: false,
    otVlanSegmented: true,
    mfaEnforced: true,
    plcRunSwitchLocked: false,
    usbPortsLocked: true,
    firmwareSha256: sha256Hex('sav-sts09-plc-v3.2.0'),
    approvalStatus: 'PENDING',
    certificate: null,
    createdBy: 'usr_ot_engineer',
    approvedBy: null,
    createdAt: twoDaysAgo,
    approvedAt: null,
  });

  state.remotePatchItems.push({
    id: 'rp_sav_kev_01',
    terminalId: termSav.id,
    portRegion: termSav.portRegion,
    kind: 'KEV_OT_PATCH',
    title: 'CISA KEV CVE-2026-1054 TOS-to-Crane Gateway Firmware Vulnerability',
    cveId: 'CVE-2026-1054',
    targetAssetName: 'STS Crane #09 Gateway',
    cisaKev: true,
    patchStatus: 'OPEN',
    detectedAt: fortyFiveDaysAgo,
    compensatingControls: '',
    approvalStatus: 'PENDING',
    certificate: null,
    createdBy: 'usr_ot_engineer',
    approvedBy: null,
    createdAt: fortyFiveDaysAgo,
  });

  // Seeded 10-Year AES-256-GCM SSI Vault Record
  storeVaultDocument(
    state,
    {
      terminalId: termLax.id,
      portRegion: termLax.portRegion,
      artifactType: 'MTSA_CSP_SSI_DOSSIER',
      title: 'USCG COTP Approved Cybersecurity Plan (33 CFR 101 Subpart F — SSI)',
      content: JSON.stringify({
        terminalId: termLax.id,
        unLocode: termLax.unLocode,
        uscgFspId: termLax.uscgFspId,
        marsec1054Verified: true,
        classification: 'SENSITIVE SECURITY INFORMATION (49 CFR PART 1520)',
      }),
      retentionMonths: 120,
      legalHold: false,
    },
    state.apiKeys[0]
  );

  // Seeded External USCG COTP Inspector Portal Invite
  state.portalInvites.push({
    id: 'inv_uscg_cotp_2026',
    code: 'USCG-COTP-2026',
    pinHash: hashSecretPin('105419'),
    terminalId: termLax.id,
    portRegion: termLax.portRegion,
    partnerType: 'USCG_COTP_INSPECTOR',
    partnerName: 'USCG Sector LA-LB COTP Maritime Cyber Inspector',
    status: 'ACTIVE',
    expiresAt: new Date(now.getTime() + 90 * 24 * 3600 * 1000).toISOString(),
    createdBy: 'usr_cyso_director',
    createdAt: twoDaysAgo,
  });

  appendAudit(state, {
    action: 'SYSTEM_SEED_INITIALIZED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    regionScope: 'ALL',
    resourceType: 'workspace',
    resourceId: 'portsecforge',
    summary: 'Seeded PortSecForge USCG MTSA 33 CFR 101 Subpart F & MARSEC Directive 105-4 workspace',
    details: { terminals: 2, controls: state.controls.length },
  });

  return state;
}

module.exports = { createSeedState };
