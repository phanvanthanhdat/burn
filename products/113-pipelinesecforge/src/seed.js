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
  classifyPipelineCorridorScope,
  buildDefaultTsaControls,
} = require('./pipesec-engine');
const { storeVaultDocument } = require('./vault-engine');

function createInitialState() {
  const now = new Date();
  const nowIso = now.toISOString();
  const future90d = new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString();
  const past30h = new Date(Date.now() - 30 * 3600 * 1000).toISOString();
  const past45d = new Date(Date.now() - 45 * 24 * 3600 * 1000).toISOString();

  const state = {
    meta: {
      product: 'PipeSecForge',
      version: '1.0.0',
      standards: [
        'TSA SD Pipeline-2021-02E',
        '49 CFR Part 1586 (Proposed)',
        'API 1164 3rd Edition',
        'PHMSA 49 CFR 192/193/195',
        'CISA 24h CIRCIA Reporting',
      ],
      createdAt: nowIso,
    },
    apiKeys: [
      {
        id: 'usr_pipeline_ciso',
        name: 'Elena Vance (VP Pipeline Cybersecurity / TSA Coordinator)',
        role: 'PIPELINE_CISO',
        regionScope: 'ALL',
        keyHash: sha256Hex('psf_ciso_demo_key_2026'),
        esigPinHash: hashSecretPin('116401'),
        active: true,
      },
      {
        id: 'usr_admin',
        name: 'System Administrator',
        role: 'ADMIN',
        regionScope: 'ALL',
        keyHash: sha256Hex('psf_admin_demo_key_2026'),
        esigPinHash: hashSecretPin('158602'),
        active: true,
      },
      {
        id: 'usr_scada_lead',
        name: 'Marcus Holt (Principal SCADA Security Architect)',
        role: 'SCADA_SECURITY_LEAD',
        regionScope: 'ALL',
        keyHash: sha256Hex('psf_scada_lead_demo_key_2026'),
        esigPinHash: hashSecretPin('202103'),
        active: true,
      },
      {
        id: 'usr_ot_eng',
        name: 'Devon Brooks (Field RTU/PLC OT Engineer)',
        role: 'OT_CONTROL_ENGINEER',
        regionScope: 'ALL',
        keyHash: sha256Hex('psf_ot_eng_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_tsa_south',
        name: 'TSA Region South Liaison',
        role: 'TSA_REGION_LIAISON',
        regionScope: 'TSA_REGION_SOUTH',
        keyHash: sha256Hex('psf_tsa_south_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_auditor',
        name: 'Independent CAP / PHMSA Auditor',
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
    corridors: [],
    controls: [],
    ccsSystems: [],
    assessments: [],
    otAccessItems: [],
    incidents: [],
    scadaVendors: [],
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

  // Corridor 1: Gulf Coast Crude Trunkline — FULLY COMPLIANT (PASS) — TSA_REGION_SOUTH
  const gulfScope = classifyPipelineCorridorScope({
    pipelineDomain: 'CRUDE_REFINED_LIQUID_TRUNKLINE',
    tsaDesignatedCritical: true,
    hcaCritical: true,
    interstateTrunkline: true,
    tsaRegion: 'TSA_REGION_SOUTH',
    leadRegulator: 'TSA_DHS',
    dailyCurtailmentUsd: 340000,
    dailyThroughput: 480000,
  });

  const gulfCorridor = {
    id: 'cor_gulf_crude_01',
    name: 'Gulf Coast Permian-to-Houston Crude Trunkline',
    operatorName: 'LoneStar Midstream Energy LP',
    phmsaOpid: 'OPID-31452',
    api1164ZoneId: 'US-LIQ-Z3-SCADA1',
    ...gulfScope,
    cipApprovedRef: 'TSA-CIP-2026-31452-REV4',
    createdBy: 'usr_pipeline_ciso',
    createdAt: nowIso,
  };

  // Corridor 2: Midwest Interstate Natural Gas Transmission — BLOCKED (Gaps + 24h CISA Overdue + Patch SLA) — TSA_REGION_MIDWEST
  const midwestScope = classifyPipelineCorridorScope({
    pipelineDomain: 'INTERSTATE_NATURAL_GAS_TRANSMISSION',
    tsaDesignatedCritical: true,
    hcaCritical: true,
    interstateTrunkline: true,
    tsaRegion: 'TSA_REGION_MIDWEST',
    leadRegulator: 'TSA_DHS',
    dailyCurtailmentUsd: 295000,
    dailyThroughput: 1650000,
  });

  const midwestCorridor = {
    id: 'cor_midwest_gas_02',
    name: 'Heartland Interstate 36-Inch Natural Gas Trunkline',
    operatorName: 'Heartland Gas Transmission Corp',
    phmsaOpid: 'OPID-42819',
    api1164ZoneId: 'US-GAS-Z1-COMP04',
    ...midwestScope,
    cipApprovedRef: 'TSA-CIP-2026-42819-DRAFT',
    createdBy: 'usr_ot_eng',
    createdAt: nowIso,
  };

  state.corridors.push(gulfCorridor, midwestCorridor);

  // Controls
  const gulfControls = buildDefaultTsaControls(gulfCorridor.id, gulfCorridor.tsaRegion, 'VERIFIED');
  const midwestControls = buildDefaultTsaControls(midwestCorridor.id, midwestCorridor.tsaRegion, 'VERIFIED');
  for (const ctrl of midwestControls) {
    if (ctrl.code === 'TSA-ACP-1' || ctrl.code === 'TSA-CCRP-1') {
      ctrl.status = 'IN_PROGRESS';
      ctrl.evidenceSummary = 'Pending field compressor station FIDO2 MFA rollout and annual island-mode drill';
    }
  }
  state.controls.push(...gulfControls, ...midwestControls);

  // Critical Cyber Systems (CCS)
  const gulfCcs = {
    id: 'ccs_gulf_scada_host',
    corridorId: gulfCorridor.id,
    tsaRegion: gulfCorridor.tsaRegion,
    name: 'Houston Primary Control Center OASyS SCADA Host',
    assetType: 'SCADA_PRIMARY_HOST',
    vendorName: 'AVEVA Pipeline Solutions',
    api1164ZoneId: 'US-LIQ-Z3-SCADA1',
    purdueLevel: 3,
    itOtSegmentedDmz: true,
    phishingResistantMfa: true,
    connectedToEnterpriseIt: true,
    unidirectionalDiodeOrBreak: true,
    passiveOtIdsActive: true,
    separateOtDirectory: true,
    firmwareSha256: sha256Hex('aveva-oasys-dna-2026-gulf-golden'),
    approvalStatus: 'APPROVED',
    createdBy: 'usr_ot_eng',
    approvedBy: 'usr_pipeline_ciso',
    approvedAt: nowIso,
    createdAt: nowIso,
  };
  gulfCcs.certificate = signCertificate(state, 'PSCS1', {
    ccsId: gulfCcs.id,
    corridorId: gulfCorridor.id,
    api1164ZoneId: gulfCcs.api1164ZoneId,
    approvedBy: 'usr_pipeline_ciso',
  }).token;

  const midwestCcs = {
    id: 'ccs_midwest_comp04_plc',
    corridorId: midwestCorridor.id,
    tsaRegion: midwestCorridor.tsaRegion,
    name: 'Compressor Station #04 Turbine ESD & Flow PLC',
    assetType: 'COMPRESSOR_ESD_PLC',
    vendorName: 'Emerson Automation',
    api1164ZoneId: 'US-GAS-Z1-COMP04',
    purdueLevel: 1,
    itOtSegmentedDmz: false,
    phishingResistantMfa: false,
    connectedToEnterpriseIt: true,
    unidirectionalDiodeOrBreak: false,
    passiveOtIdsActive: false,
    separateOtDirectory: false,
    firmwareSha256: sha256Hex('emerson-comp04-plc-v4-legacy'),
    approvalStatus: 'PENDING_CISO',
    createdBy: 'usr_ot_eng',
    createdAt: nowIso,
  };
  state.ccsSystems.push(gulfCcs, midwestCcs);

  // CAP 1/3 Annual Audits & CCRP Manual Island-Mode Drills
  const gulfAssessment = {
    id: 'cap_gulf_2026_q1',
    corridorId: gulfCorridor.id,
    tsaRegion: gulfCorridor.tsaRegion,
    stage: 'CCRP_ISLAND_MODE_DRILL',
    title: 'Gulf Trunkline Annual CCRP Island-Mode Disconnect & CAP Year-2 Audit',
    annualCoveragePct: 38,
    criticalFindingsCount: 0,
    highFindingsCount: 0,
    islandModeManualOpVerified: true,
    itOtDisconnectMinutes: 7,
    goldenBackupOfflineVerified: true,
    goldenScadaImageSha256: sha256Hex('gulf-scada-golden-backup-2026-q1'),
    status: 'APPROVED',
    createdBy: 'usr_ot_eng',
    approvedBy: 'usr_pipeline_ciso',
    approvedAt: nowIso,
    createdAt: nowIso,
  };
  gulfAssessment.certificate = signCertificate(state, 'PSCP1', {
    assessmentId: gulfAssessment.id,
    corridorId: gulfCorridor.id,
    stage: gulfAssessment.stage,
    annualCoveragePct: gulfAssessment.annualCoveragePct,
  }).token;

  const midwestAssessment = {
    id: 'cap_midwest_2026_pending',
    corridorId: midwestCorridor.id,
    tsaRegion: midwestCorridor.tsaRegion,
    stage: 'CAP_ANNUAL_THIRD_AUDIT',
    title: 'Heartland Gas Year-1 CAP Rolling Audit',
    annualCoveragePct: 22,
    criticalFindingsCount: 2,
    highFindingsCount: 4,
    islandModeManualOpVerified: false,
    itOtDisconnectMinutes: 42,
    goldenBackupOfflineVerified: false,
    goldenScadaImageSha256: sha256Hex('heartland-scada-draft'),
    status: 'PENDING_APPROVAL',
    createdBy: 'usr_ot_eng',
    createdAt: nowIso,
  };
  state.assessments.push(gulfAssessment, midwestAssessment);

  // OT Vendor Remote Access & Patch SLAs
  state.otAccessItems.push(
    {
      id: 'ot_gulf_session_01',
      corridorId: gulfCorridor.id,
      tsaRegion: gulfCorridor.tsaRegion,
      kind: 'VENDOR_REMOTE_SESSION',
      title: 'AVEVA Leak-Detection CPM Calibration Window',
      vendorName: 'AVEVA Pipeline Solutions',
      controlRoomAuthorized: true,
      mfaAndJumpHostRecorded: true,
      noDirectInternetExposure: true,
      expiresAt: future90d,
      status: 'APPROVED',
      createdBy: 'usr_ot_eng',
      approvedBy: 'usr_pipeline_ciso',
      createdAt: nowIso,
    },
    {
      id: 'ot_midwest_patch_01',
      corridorId: midwestCorridor.id,
      tsaRegion: midwestCorridor.tsaRegion,
      kind: 'PIPELINE_OT_PATCH',
      title: 'Critical DNP3 Master Outstation Buffer Overflow Patch',
      cveId: 'CVE-2026-29104',
      severity: 'CRITICAL',
      discoveredAt: past45d,
      compensatingControls: '',
      status: 'OPEN',
      createdBy: 'usr_ot_eng',
      createdAt: nowIso,
    }
  );

  // Incidents (Heartland Gas has an overdue 24h CISA incident!)
  state.incidents.push({
    id: 'inc_midwest_cisa_01',
    corridorId: midwestCorridor.id,
    tsaRegion: midwestCorridor.tsaRegion,
    category: 'VENDOR_VPN_CREDENTIAL_THEFT',
    severity: 'CRITICAL',
    status: 'OPEN',
    detectedAt: past30h,
    cisaNotifiedAt: null,
    tsaCoordNotifiedAt: null,
    islandModeFallbackReady: false,
    summary: 'Stolen third-party telemetry integrator VPN token probed Compressor Station #04 DMZ jump host',
    createdBy: 'usr_ot_eng',
    createdAt: past30h,
  });

  // SCADA / OT Vendors
  const aveaVendor = {
    id: 'vnd_aveva_gulf',
    corridorId: gulfCorridor.id,
    tsaRegion: gulfCorridor.tsaRegion,
    vendorName: 'AVEVA Pipeline Solutions',
    productLine: 'OASyS DNA SCADA & CPM Leak Detection',
    iec62443Certified: true,
    signedFirmwarePolicy: true,
    cisa24hAdvisorySla: true,
    status: 'APPROVED',
    createdBy: 'usr_ot_eng',
    approvedBy: 'usr_pipeline_ciso',
    approvedAt: nowIso,
    createdAt: nowIso,
  };
  aveaVendor.certificate = signCertificate(state, 'PSVN1', {
    vendorId: aveaVendor.id,
    vendorName: aveaVendor.vendorName,
    corridorId: gulfCorridor.id,
  }).token;
  state.scadaVendors.push(aveaVendor);

  // External Portal Invite for TSA Inspector / SCADA Vendor
  state.portalInvites.push({
    id: 'inv_tsa_gulf_2026',
    inviteCode: 'TSA-GULF-2026',
    pinHash: hashSecretPin('702104'),
    portalRole: 'TSA_INSPECTOR',
    organization: 'TSA Surface Security Inspection — Region South',
    corridorId: gulfCorridor.id,
    tsaRegion: gulfCorridor.tsaRegion,
    status: 'ACTIVE',
    expiresAt: future90d,
    createdBy: 'usr_pipeline_ciso',
    createdAt: nowIso,
  });

  // Seeded Vault Document (10-Year AES-256-GCM SSI Evidence)
  storeVaultDocument(
    state,
    {
      corridorId: gulfCorridor.id,
      tsaRegion: gulfCorridor.tsaRegion,
      artifactType: 'TSA_CIP_ARCHITECTURE_SSI',
      title: 'Gulf Coast Trunkline TSA-Approved CIP & API 1164 Level 3.5 DMZ Diagram (SSI)',
      content: JSON.stringify({
        opid: gulfCorridor.phmsaOpid,
        cipRef: gulfCorridor.cipApprovedRef,
        firewallMatrix: 'Purdue L3.5 Industrial DMZ + Owl Hardware Data Diode',
        verifiedAt: nowIso,
      }),
      retentionMonths: 120,
    },
    { id: 'usr_pipeline_ciso' }
  );

  appendAudit(state, {
    action: 'FACTORY_SEED_INITIALIZED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    regionScope: 'ALL',
    resourceType: 'system',
    resourceId: 'pipesecforge',
    summary: 'Initialized PipeSecForge TSA SD Pipeline-2021-02E & API 1164 demo workspace',
    details: { corridors: 2, controls: state.controls.length },
  });

  return state;
}

module.exports = { createInitialState };
