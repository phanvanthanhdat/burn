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
  classifyTelcoNetworkScope,
  buildDefaultTelcoControls,
} = require('./telcosec-engine');
const { storeVaultDocument } = require('./vault-engine');

function createInitialState() {
  const now = new Date();
  const nowIso = now.toISOString();
  const future90d = new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString();
  const past30h = new Date(Date.now() - 30 * 3600 * 1000).toISOString();
  const past22d = new Date(Date.now() - 22 * 24 * 3600 * 1000).toISOString();

  const state = {
    meta: {
      product: 'TelcoSecForge',
      version: '1.0.0',
      standards: [
        'UK Telecoms Security Act 2021 (TSA 2021) & Ofcom Code of Practice',
        'EU 5G Cybersecurity Toolbox (0% HRV Core / <=35% RAN Cap)',
        'EU NIS2 Directive (EU 2022/2555) Essential Telecom Providers',
        'US FCC CPNI (47 CFR Part 64 Subpart U) & Covered List Rip-and-Replace',
        'BGP RPKI / ROV / MANRS (RFC 6811) & GSMA FS.11/FS.19 / 3GPP TS 33.501',
      ],
      createdAt: nowIso,
    },
    apiKeys: [
      {
        id: 'usr_telco_ciso',
        name: 'Claire Kensington (Chief Telecom Security Officer)',
        role: 'TELCO_CISO',
        regionScope: 'ALL',
        keyHash: sha256Hex('tsf_ciso_demo_key_2026'),
        esigPinHash: hashSecretPin('335011'),
        active: true,
      },
      {
        id: 'usr_admin',
        name: 'Carrier Compliance Platform Administrator',
        role: 'ADMIN',
        regionScope: 'ALL',
        keyHash: sha256Hex('tsf_admin_demo_key_2026'),
        esigPinHash: hashSecretPin('105002'),
        active: true,
      },
      {
        id: 'usr_netsec_director',
        name: 'Henrik Lindholm (Director of Core & Signaling Security)',
        role: 'NETWORK_SECURITY_DIRECTOR',
        regionScope: 'ALL',
        keyHash: sha256Hex('tsf_netsec_demo_key_2026'),
        esigPinHash: hashSecretPin('681103'),
        active: true,
      },
      {
        id: 'usr_bgp_eng',
        name: 'Dev Patel (Principal 5GC & BGP Routing Security Engineer)',
        role: 'CORE_BGP_ENGINEER',
        regionScope: 'ALL',
        keyHash: sha256Hex('tsf_bgp_eng_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_uk_liaison',
        name: 'UK Ofcom TSA Regulatory Compliance Liaison',
        role: 'REGIONAL_REGULATORY_LIAISON',
        regionScope: 'UK_OFCOM_TSA',
        keyHash: sha256Hex('tsf_uk_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_auditor',
        name: 'Independent Ofcom / ENISA / FCC Telecom Auditor',
        role: 'AUDITOR',
        regionScope: 'ALL',
        keyHash: sha256Hex('tsf_auditor_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
    ],
    signingKeys: [],
    portalSecret: null,
    revokedJtis: [],
    networks: [],
    controls: [],
    networkNodes: [],
    complianceAudits: [],
    changePatchItems: [],
    incidents: [],
    ranCoreVendors: [],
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

  // Network 1: UK Tier-1 5G Standalone National MNO — FULLY COMPLIANT (PASS) — UK_OFCOM_TSA
  const ukScope = classifyTelcoNetworkScope({
    networkDomain: 'TIER1_NATIONAL_5G_MNO',
    telcoRegion: 'UK_OFCOM_TSA',
    leadRegulator: 'UK_OFCOM_TSA_2021',
    relevantTurnoverMillionsUsd: 2400,
    subscriberCount: 8400000,
    hrvCoreSharePct: 0,
    hrvRanSharePct: 18.5,
    rpkiRoaCoveragePct: 99.4,
    dailyOutageLossUsd: 720000,
    peakTrafficGbps: 4800.0,
  });

  const ukNetwork = {
    id: 'net_uk_thames_5g_01',
    name: 'ThamesCore UK National 5G Standalone & Fiber Backbone',
    operatorName: 'ThamesCore Telecommunications PLC',
    asn: 'AS28560',
    plmnId: '234-55',
    regulatorId: 'OFCOM-UK-4821',
    regulatorIdFormatted: 'OFCOM-UK-4821',
    ...ukScope,
    tsaStatementRef: 'OFCOM-TSA-2026-TIER1-4821',
    createdBy: 'usr_telco_ciso',
    createdAt: nowIso,
  };

  // Network 2: EU Regional 5G & Transit Carrier — BLOCKED (HRV in Core + 44% HRV RAN > 35% Cap + No RPKI ROV + No SS7 FW + Overdue 24h Incident + 14-day CVE Breach) — EU_NIS2_5G_TELECOM
  const euScope = classifyTelcoNetworkScope({
    networkDomain: 'REGIONAL_FIBER_ISP_TRANSIT',
    telcoRegion: 'EU_NIS2_5G_TELECOM',
    leadRegulator: 'EU_NIS2_ENISA_5G',
    relevantTurnoverMillionsUsd: 420,
    subscriberCount: 1350000,
    hrvCoreSharePct: 12.0,
    hrvRanSharePct: 44.0,
    rpkiRoaCoveragePct: 68.0,
    dailyOutageLossUsd: 310000,
    peakTrafficGbps: 1650.0,
  });

  const euNetwork = {
    id: 'net_eu_rhine_transit_02',
    name: 'RhineLink EU Regional 5G & Inter-AS Transit Carrier',
    operatorName: 'RhineLink Netzbetrieb GmbH',
    asn: 'AS33209',
    plmnId: '262-77',
    regulatorId: 'EU-NRA-DE-3320',
    regulatorIdFormatted: 'EU-NRA-DE-3320',
    ...euScope,
    tsaStatementRef: 'BSI-NIS2-5G-2026-REMEDIATION',
    createdBy: 'usr_bgp_eng',
    createdAt: nowIso,
  };

  state.networks.push(ukNetwork, euNetwork);

  // Controls
  const ukControls = buildDefaultTelcoControls(ukNetwork.id, ukNetwork.telcoRegion, 'VERIFIED');
  const euControls = buildDefaultTelcoControls(euNetwork.id, euNetwork.telcoRegion, 'VERIFIED');
  for (const ctrl of euControls) {
    if (ctrl.code === 'TELCO-HRV-1' || ctrl.code === 'TELCO-BGP-1' || ctrl.code === 'TELCO-SIG-1') {
      ctrl.status = 'IN_PROGRESS';
      ctrl.evidenceSummary = 'Pending HRV Core swap-out, RAN cap reduction below 35%, RPKI ROV drop-invalid & SS7 firewall cutover';
    }
  }
  state.controls.push(...ukControls, ...euControls);

  // Network Nodes
  const ukNode = {
    id: 'node_uk_lon_5gc_bgp_01',
    networkId: ukNetwork.id,
    telcoRegion: ukNetwork.telcoRegion,
    name: 'London Docklands 5GC SEPP + eBGP Border Peering Cluster #1',
    networkPlane: 'SIGNALING_STP_SEPP',
    vendorName: 'Ericsson Dual-Mode 5GC + Juniper MX Border',
    handlesBgpPeering: true,
    handlesSs7Diameter5gSba: true,
    hrvVendorFlag: false,
    managementPlaneIsolated: true,
    phishingResistantMfa: true,
    rpkiRovDropInvalid: true,
    signalingFirewallActive: true,
    tls13MtlsEnabled: true,
    firmwareSha256: sha256Hex('ericsson-5gc-sepp-juniper-mx-lon-2026-golden'),
    approvalStatus: 'APPROVED',
    createdBy: 'usr_bgp_eng',
    approvedBy: 'usr_telco_ciso',
    approvedAt: nowIso,
    createdAt: nowIso,
  };
  ukNode.certificate = signCertificate(state, 'TSND1', {
    nodeId: ukNode.id,
    networkId: ukNetwork.id,
    asn: ukNetwork.asn,
    approvedBy: 'usr_telco_ciso',
  }).token;

  const euNode = {
    id: 'node_eu_fra_hrv_border_02',
    networkId: euNetwork.id,
    telcoRegion: euNetwork.telcoRegion,
    name: 'Frankfurt DE-CIX Border Router & Legacy SS7/5GC Core Node #2',
    networkPlane: 'CORE_5GC',
    vendorName: 'Designated High-Risk Vendor Core Suite',
    handlesBgpPeering: true,
    handlesSs7Diameter5gSba: true,
    hrvVendorFlag: true,
    managementPlaneIsolated: false,
    phishingResistantMfa: false,
    rpkiRovDropInvalid: false,
    signalingFirewallActive: false,
    tls13MtlsEnabled: false,
    firmwareSha256: sha256Hex('rhinelink-legacy-hrv-core-v1'),
    approvalStatus: 'PENDING_CISO',
    createdBy: 'usr_bgp_eng',
    createdAt: nowIso,
  };
  state.networkNodes.push(ukNode, euNode);

  // Compliance Audits (HRV 35% Cap, RPKI ROA, SS7/Diameter Pen-Test)
  const ukAudit = {
    id: 'aud_uk_tsa_2026',
    networkId: ukNetwork.id,
    telcoRegion: ukNetwork.telcoRegion,
    stage: 'UK_TSA_COP_ANNUAL_AUDIT',
    title: 'ThamesCore UK 2026 Annual Ofcom TSA CoP, HRV 35% RAN Cap & MANRS RPKI Audit',
    hrvCoreSharePct: 0,
    hrvRanSharePct: 18.5,
    rpkiRoaCoveragePct: 99.4,
    ss7DiameterLeakRatePct: 0,
    logRetentionMonths: 18,
    unresolvedCriticalFindings: 0,
    minorObservationsCount: 1,
    emergencyCallingResilienceVerified: true,
    goldenConfigSha256: sha256Hex('thamescore-airgapped-5gc-bgp-golden-2026'),
    status: 'APPROVED',
    createdBy: 'usr_bgp_eng',
    approvedBy: 'usr_telco_ciso',
    approvedAt: nowIso,
    createdAt: nowIso,
  };
  ukAudit.certificate = signCertificate(state, 'TSAU1', {
    auditId: ukAudit.id,
    networkId: ukNetwork.id,
    stage: ukAudit.stage,
    hrvRanSharePct: ukAudit.hrvRanSharePct,
    rpkiRoaCoveragePct: ukAudit.rpkiRoaCoveragePct,
  }).token;

  const euAudit = {
    id: 'aud_eu_hrv_breach_2026',
    networkId: euNetwork.id,
    telcoRegion: euNetwork.telcoRegion,
    stage: 'EU_5G_HRV_CAP_ASSESSMENT',
    title: 'RhineLink EU 5G Toolbox HRV 35% Cap & SS7 Signaling Pen-Test (NON-COMPLIANT)',
    hrvCoreSharePct: 12.0,
    hrvRanSharePct: 44.0,
    rpkiRoaCoveragePct: 68.0,
    ss7DiameterLeakRatePct: 14.5,
    logRetentionMonths: 6,
    unresolvedCriticalFindings: 3,
    minorObservationsCount: 5,
    emergencyCallingResilienceVerified: false,
    goldenConfigSha256: sha256Hex('rhinelink-draft-recovery-config'),
    status: 'PENDING_APPROVAL',
    createdBy: 'usr_bgp_eng',
    createdAt: nowIso,
  };
  state.complianceAudits.push(ukAudit, euAudit);

  // Core/BGP Change Windows & 14-Day Edge CVE Patch SLAs
  state.changePatchItems.push(
    {
      id: 'chg_uk_rpki_rollout_01',
      networkId: ukNetwork.id,
      telcoRegion: ukNetwork.telcoRegion,
      kind: 'BGP_CORE_CHANGE_WINDOW',
      title: 'LINX Peering RPKI VRP Validator Upgrade & TCP-AO Key Rollover (CAB-2026-118)',
      vendorName: 'Juniper Networks Carrier Routing',
      nocDirectorAuthorized: true,
      changeTicketApproved: true,
      pawMfaRecorded: true,
      noOffshoreUnauthorizedAdmin: true,
      expiresAt: future90d,
      status: 'APPROVED',
      createdBy: 'usr_bgp_eng',
      approvedBy: 'usr_telco_ciso',
      createdAt: nowIso,
    },
    {
      id: 'chg_eu_edge_cve_01',
      networkId: euNetwork.id,
      telcoRegion: euNetwork.telcoRegion,
      kind: 'TELCO_CVE_PATCH',
      title: 'Critical BGP Edge Router & Diameter DRA Remote Code Execution KEV Patch',
      cveId: 'CVE-2025-20188',
      severity: 'CRITICAL',
      discoveredAt: past22d,
      compensatingControls: '',
      status: 'OPEN',
      createdBy: 'usr_bgp_eng',
      createdAt: nowIso,
    }
  );

  // Incidents (EU RhineLink has an active overdue 24h NIS2/Ofcom BGP Hijack + SS7 Intercept incident!)
  state.incidents.push({
    id: 'inc_eu_ss7_bgp_01',
    networkId: euNetwork.id,
    telcoRegion: euNetwork.telcoRegion,
    category: 'SS7_DIAMETER_SUBSCRIBER_INTERCEPT',
    severity: 'CRITICAL',
    status: 'OPEN',
    involvesCpniOrLawfulIntercept: true,
    detectedAt: past30h,
    ofcomNis2NotifiedAt: null,
    fccCpniNotifiedAt: null,
    emergencyCallingVerified: false,
    summary: 'Unauthorized MAP SendRoutingInfoForSM & Diameter Update-Location-Request probe bypassed unpatched STP, exposing roaming subscriber CPNI metadata',
    createdBy: 'usr_bgp_eng',
    createdAt: past30h,
  });

  // RAN / Core Equipment Vendors
  const ericssonVendor = {
    id: 'vnd_ericsson_uk',
    networkId: ukNetwork.id,
    telcoRegion: ukNetwork.telcoRegion,
    vendorName: 'Ericsson AB — 5G Standalone Core & Open RAN',
    productLine: 'Dual-Mode 5G Core (AMF/SMF/UPF/SEPP) & Massive MIMO RAN',
    isHighRiskVendor: false,
    deployedInCore: true,
    fccCoveredListCleared: true,
    signedFirmwareSbom: true,
    tsa24hVulnerabilitySla: true,
    status: 'APPROVED',
    createdBy: 'usr_bgp_eng',
    approvedBy: 'usr_telco_ciso',
    approvedAt: nowIso,
    createdAt: nowIso,
  };
  ericssonVendor.certificate = signCertificate(state, 'TSVN1', {
    vendorId: ericssonVendor.id,
    vendorName: ericssonVendor.vendorName,
    networkId: ukNetwork.id,
  }).token;
  state.ranCoreVendors.push(ericssonVendor);

  // External Portal Invite for UK Ofcom TSA Inspector
  state.portalInvites.push({
    id: 'inv_ofcom_uk_2026',
    inviteCode: 'OFCOM-UK-2026',
    pinHash: hashSecretPin('335019'),
    portalRole: 'OFCOM_NRA_INSPECTOR',
    organization: 'UK Ofcom — Telecoms Security Compliance & Enforcement Directorate',
    networkId: ukNetwork.id,
    telcoRegion: ukNetwork.telcoRegion,
    status: 'ACTIVE',
    expiresAt: future90d,
    createdBy: 'usr_telco_ciso',
    createdAt: nowIso,
  });

  // Seeded 10-Year AES-256-GCM Telecom Regulatory Evidence Vault Document
  storeVaultDocument(
    state,
    {
      networkId: ukNetwork.id,
      telcoRegion: ukNetwork.telcoRegion,
      artifactType: 'OFCOM_TSA_HRV_DOSSIER',
      title: 'ThamesCore UK Ofcom TSA s.105Z1 HRV 0%-Core / 18.5%-RAN Attestation & RPKI ROA Proof',
      content: JSON.stringify({
        asn: ukNetwork.asn,
        plmnId: ukNetwork.plmnId,
        regulatorId: ukNetwork.regulatorId,
        tsaStatementRef: ukNetwork.tsaStatementRef,
        hrvCoreSharePct: 0,
        hrvRanSharePct: 18.5,
        rpkiRoaCoveragePct: 99.4,
        verifiedAt: nowIso,
      }),
      retentionMonths: 120,
    },
    { id: 'usr_telco_ciso' }
  );

  appendAudit(state, {
    action: 'FACTORY_SEED_INITIALIZED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    regionScope: 'ALL',
    resourceType: 'system',
    resourceId: 'telcosecforge',
    summary: 'Initialized TelcoSecForge UK TSA / EU 5G Toolbox / US FCC CPNI & BGP RPKI demo workspace',
    details: { networks: 2, controls: state.controls.length },
  });

  return state;
}

module.exports = { createInitialState };
