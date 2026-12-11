'use strict';

const {
  sha256Hex,
  hashSecretPin,
  ensureSigningKeys,
  ensurePortalSecret,
  signCertificate,
  appendAudit,
} = require('./security');
const { classifyFacilityScope, buildBaselineControls } = require('./biosec-engine');
const { storeVaultDocument } = require('./vault-engine');

function createSeedState() {
  const now = new Date();
  const nowIso = now.toISOString();
  const twoDaysAgo = new Date(now.getTime() - 2 * 24 * 3600 * 1000).toISOString();
  const fortyFiveDaysAgo = new Date(now.getTime() - 45 * 24 * 3600 * 1000).toISOString();

  const state = {
    meta: {
      product: 'BioSecForge',
      version: '1.0.0',
      standards: [
        'CDC 42 CFR Part 73 (FSAP Select Agents)',
        'USDA APHIS 7 CFR Part 331 / 9 CFR Part 121',
        'HHS Synthetic Nucleic Acid Screening Framework',
        'ISO 35001:2019 Biorisk Management',
        'EU Directive 2000/54/EC & NIS2 Biopharma',
      ],
      createdAt: nowIso,
    },
    apiKeys: [
      {
        id: 'usr_ro_director',
        name: 'Dr. Clara Hayes (FSAP Responsible Official)',
        role: 'RESPONSIBLE_OFFICIAL',
        regionScope: 'ALL',
        keyHash: sha256Hex('bsf_ro_demo_key_2026'),
        esigPinHash: hashSecretPin('427311'),
        active: true,
      },
      {
        id: 'usr_bso_officer',
        name: 'Dr. Kenji Sato (Alternate RO & Biosafety Officer)',
        role: 'BIOSAFETY_OFFICER',
        regionScope: 'ALL',
        keyHash: sha256Hex('bsf_bso_demo_key_2026'),
        esigPinHash: hashSecretPin('350019'),
        active: true,
      },
      {
        id: 'usr_lab_ot_eng',
        name: 'Nadia Patel (Principal Bioreactor & Lab OT Engineer)',
        role: 'LAB_OT_ENGINEER',
        regionScope: 'ALL',
        keyHash: sha256Hex('bsf_ot_eng_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_cdc_liaison',
        name: 'Dr. Owen Brooks (US CDC FSAP Regional Liaison)',
        role: 'FSAP_REGIONAL_LIAISON',
        regionScope: 'US_CDC_FSAP',
        keyHash: sha256Hex('bsf_cdc_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_auditor',
        name: 'Evelyn Mercer (Independent FSAP / ISO 35001 Auditor)',
        role: 'AUDITOR',
        regionScope: 'ALL',
        keyHash: sha256Hex('bsf_auditor_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
    ],
    signingKeys: [],
    portalSecret: null,
    revokedJtis: [],
    facilities: [],
    controls: [],
    labOtAssets: [],
    bioriskAudits: [],
    dnaPatchItems: [],
    incidents: [],
    bioVendors: [],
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

  // Facility 1: Compliant US CDC FSAP BSL-4 High-Containment Virology Institute (PASS)
  const atlScope = classifyFacilityScope({
    labDomain: 'BSL4_MAXIMUM_CONTAINMENT',
    bioRegion: 'US_CDC_FSAP',
    activeContainmentSuites: 4,
    tier1AgentCount: 3,
    dnaSynthesizerCount: 0,
    annualVialTransfers: 320,
  });
  const facAtl = {
    id: 'fac_cdc_bsl4_atl_01',
    name: 'Atlanta High-Containment BSL-4 Virology & Biodefense Institute',
    fsapEntityId: 'C2026-0042',
    cliaIsoLabId: '11D2042001',
    primaryPathogenTaxId: 'txid186538',
    primaryPathogenName: 'Zaire ebolavirus',
    responsibleOfficialName: 'Dr. Clara Hayes',
    dailyBatchShutdownUsd: 260000,
    ...atlScope,
    createdBy: 'usr_ro_director',
    createdAt: twoDaysAgo,
  };
  state.facilities.push(facAtl);

  const atlControls = buildBaselineControls(facAtl.id, facAtl.bioRegion).map((c) => ({
    ...c,
    status: 'VERIFIED',
    evidenceRef: `CDC-FSAP-ATL-${c.code}`,
  }));
  state.controls.push(...atlControls);

  const atlAssetPayload = {
    assetId: 'lot_atl_hvac_01',
    facilityId: facAtl.id,
    name: 'BSL-4 Suite A Negative-Pressure HVAC/HEPA BMS & Freezer PACS',
    assetClass: 'NEGATIVE_PRESSURE_HVAC_HEPA_BMS',
    approvedAt: twoDaysAgo,
  };
  const atlAssetCert = signCertificate(state, 'BSOT1', atlAssetPayload);
  state.labOtAssets.push({
    id: 'lot_atl_hvac_01',
    facilityId: facAtl.id,
    bioRegion: facAtl.bioRegion,
    name: 'BSL-4 Suite A Negative-Pressure HVAC/HEPA BMS & Freezer PACS',
    assetClass: 'NEGATIVE_PRESSURE_HVAC_HEPA_BMS',
    vendorName: 'BioContainment Controls Corp',
    tier1AgentAsset: true,
    dualCustodyBiometricEnforced: true,
    otAirGapSegmented: true,
    outboundTelemetryBlocked: true,
    mfaEnforced: true,
    plcRunSwitchLocked: true,
    usbPortsLocked: true,
    firmwareSha256: sha256Hex('atl-bsl4-hvac-bms-v6.1.0-golden'),
    approvalStatus: 'APPROVED',
    certificate: atlAssetCert.token,
    createdBy: 'usr_lab_ot_eng',
    approvedBy: 'usr_ro_director',
    createdAt: twoDaysAgo,
    approvedAt: twoDaysAgo,
  });

  const atlAuditCert = signCertificate(state, 'BSAU1', {
    auditId: 'aud_atl_2026_q4',
    facilityId: facAtl.id,
    stage: 'CDC_USDA_FSAP_TRIENNIAL_INSPECTION',
    approvedAt: twoDaysAgo,
  });
  state.bioriskAudits.push({
    id: 'aud_atl_2026_q4',
    facilityId: facAtl.id,
    bioRegion: facAtl.bioRegion,
    stage: 'CDC_USDA_FSAP_TRIENNIAL_INSPECTION',
    title: 'CDC FSAP Triennial Inspection & Semiannual Tier-1 Vial Reconciliation',
    unreconciledVialDiscrepancies: 0,
    unscreenedSraPersonnel: 0,
    negativePressureHepaVerified: true,
    mfaCoveragePct: 100,
    criticalFindingsOpen: 0,
    manualContainmentFailSafeVerified: true,
    offlineGoldenBackupSha256: sha256Hex('atl-lims-vial-custody-golden-2026'),
    approvalStatus: 'APPROVED',
    certificate: atlAuditCert.token,
    createdBy: 'usr_lab_ot_eng',
    approvedBy: 'usr_bso_officer',
    createdAt: twoDaysAgo,
    approvedAt: twoDaysAgo,
  });

  const atlVendorCert = signCertificate(state, 'BSVN1', {
    vendorId: 'vnd_biocontainment_01',
    facilityId: facAtl.id,
    vendorName: 'BioContainment Controls Corp',
    approvedAt: twoDaysAgo,
  });
  state.bioVendors.push({
    id: 'vnd_biocontainment_01',
    facilityId: facAtl.id,
    bioRegion: facAtl.bioRegion,
    vendorName: 'BioContainment Controls Corp',
    suppliesDnaSynthesizers: false,
    hhsScreeningCompliant: true,
    signedFirmwareSbom: true,
    noCloudTelemetryCertified: true,
    status: 'APPROVED',
    certificate: atlVendorCert.token,
    createdBy: 'usr_lab_ot_eng',
    approvedBy: 'usr_ro_director',
    createdAt: twoDaysAgo,
    approvedAt: twoDaysAgo,
  });

  // Facility 2: Blocked USDA APHIS BSL-3 Ag & Gene-Synthesis Foundry
  const iaScope = classifyFacilityScope({
    labDomain: 'DNA_SYNTHESIS_FOUNDRY',
    bioRegion: 'US_USDA_APHIS',
    activeContainmentSuites: 3,
    tier1AgentCount: 2,
    dnaSynthesizerCount: 6,
    annualVialTransfers: 640,
  });
  const facIa = {
    id: 'fac_usda_synth_ia_02',
    name: 'Midwest APHIS BSL-3 Ag & Gene-Synthesis Foundry',
    fsapEntityId: 'A2026-0118',
    cliaIsoLabId: 'ISO35001-2026-0118',
    primaryPathogenTaxId: 'txid1392',
    primaryPathogenName: 'Bacillus anthracis',
    responsibleOfficialName: 'Dr. Kenji Sato',
    dailyBatchShutdownUsd: 240000,
    ...iaScope,
    createdBy: 'usr_bso_officer',
    createdAt: twoDaysAgo,
  };
  state.facilities.push(facIa);

  const iaControls = buildBaselineControls(facIa.id, facIa.bioRegion).map((c) => ({
    ...c,
    status: c.code === 'BIO-DNA-2' || c.code === 'BIO-OT-1' ? 'IN_PROGRESS' : 'VERIFIED',
    evidenceRef: c.code === 'BIO-DNA-2' || c.code === 'BIO-OT-1' ? '' : `USDA-APHIS-IA-${c.code}`,
  }));
  state.controls.push(...iaControls);

  state.labOtAssets.push({
    id: 'lot_ia_synth_04',
    facilityId: facIa.id,
    bioRegion: facIa.bioRegion,
    name: 'Benchtop Gene Synthesizer #04 (Unisolated Cloud Telemetry)',
    assetClass: 'DNA_OLIGO_SYNTHESIZER_OT',
    vendorName: 'HelixSynth Automation AG',
    tier1AgentAsset: true,
    dualCustodyBiometricEnforced: false,
    otAirGapSegmented: false,
    outboundTelemetryBlocked: false,
    mfaEnforced: true,
    plcRunSwitchLocked: true,
    usbPortsLocked: true,
    firmwareSha256: sha256Hex('ia-synth04-fw-v2.4.1'),
    approvalStatus: 'PENDING',
    certificate: null,
    createdBy: 'usr_lab_ot_eng',
    approvedBy: null,
    createdAt: twoDaysAgo,
    approvedAt: null,
  });

  state.dnaPatchItems.push({
    id: 'dp_ia_soc_01',
    facilityId: facIa.id,
    bioRegion: facIa.bioRegion,
    kind: 'DNA_SYNTHESIS_ORDER_SCREEN',
    title: 'Order #DNA-2026-8841 — 420 nt Anthrax Protective Antigen Fragment (SoC Hold)',
    customerKycVerified: true,
    sanctionsCleared: true,
    sequenceLengthNt: 420,
    screeningEnginesClean: 2,
    sequenceOfConcernFlagged: true,
    legitimateUseEndUserVerified: false,
    fbiWmdEscalationCleared: false,
    sequenceManifestSha256: sha256Hex('dna-order-2026-8841-manifest'),
    approvalStatus: 'PENDING',
    certificate: null,
    createdBy: 'usr_lab_ot_eng',
    approvedBy: null,
    createdAt: twoDaysAgo,
    approvedAt: null,
  });

  state.dnaPatchItems.push({
    id: 'dp_ia_kev_02',
    facilityId: facIa.id,
    bioRegion: facIa.bioRegion,
    kind: 'LAB_OT_KEV_PATCH',
    title: 'CISA KEV CVE-2026-4273 Bioreactor SCADA HMI Auth Bypass',
    cveId: 'CVE-2026-4273',
    targetAssetName: 'BSL-3 Bioreactor Bay 2 HMI',
    cisaKev: true,
    patchStatus: 'OPEN',
    detectedAt: fortyFiveDaysAgo,
    compensatingControls: '',
    approvalStatus: 'PENDING',
    certificate: null,
    createdBy: 'usr_lab_ot_eng',
    approvedBy: null,
    createdAt: fortyFiveDaysAgo,
    approvedAt: null,
  });

  // Seeded 10-Year AES-256-GCM Biorisk Security Vault Record
  storeVaultDocument(
    state,
    {
      facilityId: facAtl.id,
      bioRegion: facAtl.bioRegion,
      artifactType: 'FSAP_SECURITY_PLAN_42CFR73',
      title: 'CDC FSAP Approved Tier-1 Select Agent Security Plan (42 CFR §73.11)',
      content: JSON.stringify({
        facilityId: facAtl.id,
        fsapEntityId: facAtl.fsapEntityId,
        cliaIsoLabId: facAtl.cliaIsoLabId,
        dualCustodyVerified: true,
        classification: 'RESTRICTED FSAP SELECT AGENT SECURITY PLAN (42 CFR §73.11)',
      }),
      retentionMonths: 120,
      legalHold: false,
    },
    state.apiKeys[0]
  );

  // Seeded External CDC/USDA FSAP Inspector Portal Invite
  state.portalInvites.push({
    id: 'inv_cdc_fsap_2026',
    code: 'CDC-FSAP-2026',
    pinHash: hashSecretPin('731901'),
    facilityId: facAtl.id,
    bioRegion: facAtl.bioRegion,
    partnerType: 'CDC_USDA_FSAP_INSPECTOR',
    partnerName: 'CDC DRSC / FSAP Lead Biosecurity Inspector',
    status: 'ACTIVE',
    expiresAt: new Date(now.getTime() + 90 * 24 * 3600 * 1000).toISOString(),
    createdBy: 'usr_ro_director',
    createdAt: twoDaysAgo,
  });

  appendAudit(state, {
    action: 'SYSTEM_SEED_INITIALIZED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    regionScope: 'ALL',
    resourceType: 'workspace',
    resourceId: 'biosecforge',
    summary: 'Seeded BioSecForge CDC/USDA FSAP 42 CFR Part 73, HHS DNA Screening & ISO 35001 workspace',
    details: { facilities: 2, controls: state.controls.length },
  });

  return state;
}

module.exports = { createSeedState };
