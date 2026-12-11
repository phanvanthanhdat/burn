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
  CIP_CONTROL_CATALOG,
  classifyBesImpact,
  evaluatePatchSla,
  evaluateAccessRevocation,
  evaluateBaselineChange,
  evaluateCip008IncidentSla,
  evaluateSupplyChainVendor,
} = require('./nerc-engine');
const { storeVaultDocument } = require('./vault-engine');

function createInitialState() {
  const now = new Date();
  const nowIso = now.toISOString();
  const fortyFiveDaysAgoIso = new Date(now.getTime() - 45 * 24 * 3600 * 1000).toISOString();
  const tenDaysAgoIso = new Date(now.getTime() - 10 * 24 * 3600 * 1000).toISOString();
  const thirtyHoursAgoIso = new Date(now.getTime() - 30 * 3600 * 1000).toISOString();
  const twoHoursAgoIso = new Date(now.getTime() - 2 * 3600 * 1000).toISOString();
  const ninetyMinutesAgoIso = new Date(now.getTime() - 90 * 60 * 1000).toISOString();
  const expires12m = new Date(now.getTime() + 365 * 24 * 3600 * 1000).toISOString();

  const state = {
    version: '1.0.0',
    product: 'NERCForge',
    createdAt: nowIso,
    signingKeys: [],
    portalSecret: null,
    revokedJtis: [],
    governance: {
      globalFreeze: { active: false, reason: null },
      regionFreezes: {},
    },
    lastRadarRunAt: null,
    radarSnapshots: [],
    apiKeys: [
      {
        id: 'usr_admin',
        name: 'Robert Mercer (VP Grid Security / Admin)',
        role: 'ADMIN',
        regionScope: 'ALL',
        keyHash: sha256Hex('nerc_admin_demo_key_110'),
        esigPinHash: hashSecretPin('918273'),
        active: true,
      },
      {
        id: 'usr_cipsm',
        name: 'Patricia Alvarez (CIP Senior Manager)',
        role: 'CIP_SENIOR_MANAGER',
        regionScope: 'ALL',
        keyHash: sha256Hex('nerc_cipsm_demo_key_110'),
        esigPinHash: hashSecretPin('827364'),
        active: true,
      },
      {
        id: 'usr_comp',
        name: 'Daniel Cho (NERC CIP Compliance Lead)',
        role: 'COMPLIANCE_LEAD',
        regionScope: 'ALL',
        keyHash: sha256Hex('nerc_comp_demo_key_110'),
        esigPinHash: hashSecretPin('736455'),
        active: true,
      },
      {
        id: 'usr_oteng',
        name: 'Megan Brooks (OT Patch & Substation Eng)',
        role: 'OT_PATCH_ENGINEER',
        regionScope: 'ALL',
        keyHash: sha256Hex('nerc_oteng_demo_key_110'),
        esigPinHash: hashSecretPin('645546'),
        active: true,
      },
      {
        id: 'usr_wecc',
        name: 'Carlos Ramirez (WECC Regional Ops Lead)',
        role: 'REGIONAL_OPS_LEAD',
        regionScope: 'WECC',
        keyHash: sha256Hex('nerc_wecc_demo_key_110'),
        esigPinHash: hashSecretPin('554637'),
        active: true,
      },
      {
        id: 'usr_auditor',
        name: 'Hannah Grant (Regional Entity ERO Auditor)',
        role: 'AUDITOR',
        regionScope: 'ALL',
        keyHash: sha256Hex('nerc_auditor_demo_key_110'),
        esigPinHash: hashSecretPin('463728'),
        active: true,
      },
    ],
    facilities: [],
    controls: [],
    patches: [],
    revocations: [],
    baselines: [],
    incidents: [],
    vendors: [],
    waivers: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    vault: null,
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);

  // Facility 1: Fully certified & PASSING WECC High-Impact RC Control Center
  const weccClass = classifyBesImpact({
    functionalRole: 'RC',
    facilityType: 'CONTROL_CENTER',
    isControlCenter: true,
    generationMw: 4800,
    maxVoltageKv: 500,
    lines200to299Kv: 4,
    lines300to499Kv: 3,
  });
  const weccCert = signCertificate(state, 'NCBS1', {
    facilityId: 'fac_wecc_cc',
    facilityName: 'PacificGrid Western Interconnection RC Control Center',
    ncrId: 'NCR01482',
    espId: 'ESP-WECC-001',
    regionalEntity: 'WECC',
    impactRating: weccClass.impactRating,
    matchedCriteria: weccClass.matchedCriteria,
  });

  // Facility 2: BLOCKED RF Medium-Impact 500 kV Transmission Substation (multiple live CIP findings)
  const rfClass = classifyBesImpact({
    functionalRole: 'TOP',
    facilityType: 'TRANSMISSION_SUBSTATION',
    isControlCenter: false,
    generationMw: 0,
    maxVoltageKv: 500,
    lines200to299Kv: 2,
    lines300to499Kv: 3,
  });

  // Facility 3: TEXAS_RE Medium-Impact 1,650 MW BESS + Solar IPP
  const ercotClass = classifyBesImpact({
    functionalRole: 'GOP',
    facilityType: 'BESS_SOLAR_WIND_IPP',
    isControlCenter: false,
    generationMw: 1650,
    reactiveMvar: 600,
    maxVoltageKv: 345,
    lines200to299Kv: 1,
    lines300to499Kv: 2,
  });

  state.facilities.push(
    {
      id: 'fac_wecc_cc',
      name: 'PacificGrid Western Interconnection RC Control Center',
      organizationName: 'PacificGrid Reliability Authority',
      regionalEntity: 'WECC',
      functionalRole: 'RC',
      facilityType: 'CONTROL_CENTER',
      ncrId: 'NCR01482',
      espId: 'ESP-WECC-001',
      isControlCenter: true,
      generationMw: 4800,
      reactiveMvar: 1200,
      maxVoltageKv: 500,
      lines200to299Kv: 4,
      lines300to499Kv: 3,
      isBlackstart: false,
      isUflsUvlsOrRas: true,
      besAssetCount: 84,
      classification: weccClass,
      cipSeniorManagerCertified: true,
      certificationCertificate: weccCert.token,
      certifiedAt: nowIso,
      certifiedBy: 'usr_cipsm',
      createdBy: 'usr_oteng',
      createdAt: nowIso,
    },
    {
      id: 'fac_rf_sub500',
      name: 'MidAtlantic 500 kV Ring-Bus Transmission Substation',
      organizationName: 'MidAtlantic Transmission Partners LLC',
      regionalEntity: 'RF',
      functionalRole: 'TOP',
      facilityType: 'TRANSMISSION_SUBSTATION',
      ncrId: 'NCR02819',
      espId: 'ESP-RF500-002',
      isControlCenter: false,
      generationMw: 0,
      reactiveMvar: 850,
      maxVoltageKv: 500,
      lines200to299Kv: 2,
      lines300to499Kv: 3,
      isBlackstart: false,
      isUflsUvlsOrRas: true,
      besAssetCount: 42,
      classification: rfClass,
      cipSeniorManagerCertified: false,
      certificationCertificate: null,
      certifiedAt: null,
      certifiedBy: null,
      createdBy: 'usr_oteng',
      createdAt: nowIso,
    },
    {
      id: 'fac_ercot_bess',
      name: 'Permian Horizon 1,650 MW Hybrid Solar & Grid-Forming BESS',
      organizationName: 'Permian Horizon Energy IPP',
      regionalEntity: 'TEXAS_RE',
      functionalRole: 'GOP',
      facilityType: 'BESS_SOLAR_WIND_IPP',
      ncrId: 'NCR09341',
      espId: 'ESP-ERCOT-003',
      isControlCenter: false,
      generationMw: 1650,
      reactiveMvar: 600,
      maxVoltageKv: 345,
      lines200to299Kv: 1,
      lines300to499Kv: 2,
      isBlackstart: false,
      isUflsUvlsOrRas: false,
      besAssetCount: 36,
      classification: ercotClass,
      cipSeniorManagerCertified: false,
      certificationCertificate: null,
      certifiedAt: null,
      certifiedBy: null,
      createdBy: 'usr_oteng',
      createdAt: nowIso,
    }
  );

  // Seed CIP-002..CIP-013 controls per facility
  let ctlSeq = 1;
  for (const fac of state.facilities) {
    const status = fac.id === 'fac_wecc_cc' ? 'COMPLIANT' : 'IN_PROGRESS';
    for (const tpl of CIP_CONTROL_CATALOG) {
      if (!tpl.mandatoryFor.includes(fac.classification.impactRating)) continue;
      state.controls.push({
        id: `ctl_${fac.id}_${String(ctlSeq++).padStart(2, '0')}`,
        facilityId: fac.id,
        regionalEntity: fac.regionalEntity,
        code: tpl.code,
        standard: tpl.standard,
        title: tpl.title,
        category: tpl.category,
        status,
        evidenceRef: status === 'COMPLIANT' ? `RSAW-2026-${tpl.code}` : null,
        updatedBy: status === 'COMPLIANT' ? 'usr_cipsm' : 'usr_oteng',
        updatedAt: nowIso,
      });
    }
  }

  // Seed CIP-007 35-Day Patch Assessments
  const weccPatch = {
    id: 'pat_wecc_ems01',
    facilityId: 'fac_wecc_cc',
    regionalEntity: 'WECC',
    besAssetId: 'BCA-WECC-001',
    patchSource: 'GE Vernova / SEL EMS Security Advisory',
    advisoryId: 'ICSA-26-041-01',
    cveId: 'CVE-2026-21409',
    releasedAt: tenDaysAgoIso,
    evaluatedAt: tenDaysAgoIso,
    applicable: true,
    installedAt: nowIso,
    mitigationPlanText: null,
    mitigationDueDate: null,
    mitigationApproved: false,
    status: 'PATCH_INSTALLED',
    certificate: null,
    approvedBy: 'usr_cipsm',
    approvedAt: nowIso,
    createdBy: 'usr_oteng',
    createdAt: tenDaysAgoIso,
  };
  weccPatch.sla = evaluatePatchSla(weccPatch);
  weccPatch.certificate = signCertificate(state, 'NCPT1', {
    patchId: weccPatch.id,
    facilityId: weccPatch.facilityId,
    besAssetId: weccPatch.besAssetId,
    advisoryId: weccPatch.advisoryId,
    status: weccPatch.status,
    slaCompliance: weccPatch.sla.complianceStatus,
  }).token;

  const rfOverduePatch = {
    id: 'pat_rf_overdue',
    facilityId: 'fac_rf_sub500',
    regionalEntity: 'RF',
    besAssetId: 'BCA-SUB500-001',
    patchSource: 'Siemens SIPROTEC 5 Relay Security Bulletin',
    advisoryId: 'SSA-849201',
    cveId: 'CVE-2026-19044',
    releasedAt: fortyFiveDaysAgoIso,
    evaluatedAt: null,
    applicable: true,
    installedAt: null,
    mitigationPlanText: null,
    mitigationDueDate: null,
    mitigationApproved: false,
    status: 'PENDING_APPROVAL',
    certificate: null,
    createdBy: 'usr_oteng',
    createdAt: fortyFiveDaysAgoIso,
  };
  rfOverduePatch.sla = evaluatePatchSla(rfOverduePatch);
  state.patches.push(weccPatch, rfOverduePatch);

  // Seed CIP-004 24-Hour Access Revocations
  const weccRev = {
    id: 'rev_wecc_01',
    facilityId: 'fac_wecc_cc',
    regionalEntity: 'WECC',
    personnelName: 'Jordan Vance (Former SCADA Eng)',
    employeeId: 'EMP-8821',
    triggerType: 'FOR_CAUSE_TERMINATION',
    triggeredAt: twoHoursAgoIso,
    revokedAt: nowIso,
    hadInteractiveRemoteAccess: true,
    hadSharedAccounts: true,
    sharedAccountPasswordRotated: true,
    hadBcsiAccess: true,
    bcsiAccessRevoked: true,
    praVerified: true,
    status: 'ATTESTED',
    certificate: null,
    attestedBy: 'usr_cipsm',
    attestedAt: nowIso,
    createdBy: 'usr_oteng',
    createdAt: twoHoursAgoIso,
  };
  weccRev.evaluation = evaluateAccessRevocation(weccRev);
  weccRev.certificate = signCertificate(state, 'NCAR1', {
    revocationId: weccRev.id,
    facilityId: weccRev.facilityId,
    personnelName: weccRev.personnelName,
    triggerType: weccRev.triggerType,
    elapsedHours: weccRev.evaluation.elapsedHours,
    slaHoursLimit: weccRev.evaluation.slaHoursLimit,
    slaBreached: weccRev.evaluation.slaBreached,
  }).token;

  const rfBreachRev = {
    id: 'rev_rf_overdue',
    facilityId: 'fac_rf_sub500',
    regionalEntity: 'RF',
    personnelName: 'Kyle Dawson (Substation Relay Tech)',
    employeeId: 'EMP-4410',
    triggerType: 'FOR_CAUSE_TERMINATION',
    triggeredAt: thirtyHoursAgoIso,
    revokedAt: null,
    hadInteractiveRemoteAccess: true,
    hadSharedAccounts: true,
    sharedAccountPasswordRotated: false,
    hadBcsiAccess: true,
    bcsiAccessRevoked: false,
    praVerified: true,
    status: 'PENDING_ATTESTATION',
    certificate: null,
    createdBy: 'usr_oteng',
    createdAt: thirtyHoursAgoIso,
  };
  rfBreachRev.evaluation = evaluateAccessRevocation(rfBreachRev);
  state.revocations.push(weccRev, rfBreachRev);

  // Seed CIP-010 Baseline & TCA Records
  const weccGoldenHash = sha256Hex('BCA-WECC-001:RHEL9.4-EMS-GOLDEN-2026');
  const weccBsl = {
    id: 'bsl_wecc_01',
    facilityId: 'fac_wecc_cc',
    regionalEntity: 'WECC',
    besAssetId: 'BCA-WECC-001',
    osFirmwareVersion: 'RHEL 9.4 Hardened EMS / SEL-3555 RTAC FW 14.3',
    softwareInventory: ['GE-e-terra-EMS-4.2', 'SEL-acSELerator-6.12'],
    logicalPorts: ['TCP/20000-DNP3-TLS', 'TCP/2404-IEC104'],
    expectedBaselineSha256: weccGoldenHash,
    observedBaselineSha256: weccGoldenHash,
    changeAuthorized: true,
    testEnvValidated: true,
    isTransientCyberAsset: false,
    tcaMalwareScanPassed: true,
    tcaAvSignatureAgeDays: 1,
    daysSinceLastActiveMonitor: 8,
    status: 'APPROVED',
    certificate: null,
    approvedBy: 'usr_cipsm',
    approvedAt: nowIso,
    createdBy: 'usr_oteng',
    createdAt: nowIso,
  };
  weccBsl.evaluation = evaluateBaselineChange(weccBsl, 'HIGH');
  weccBsl.certificate = signCertificate(state, 'NCBL1', {
    baselineId: weccBsl.id,
    facilityId: weccBsl.facilityId,
    besAssetId: weccBsl.besAssetId,
    expectedBaselineSha256: weccBsl.expectedBaselineSha256,
    observedBaselineSha256: weccBsl.observedBaselineSha256,
    isTransientCyberAsset: false,
    integrityScore: weccBsl.evaluation.integrityScore,
  }).token;

  const rfDriftBsl = {
    id: 'bsl_rf_drift',
    facilityId: 'fac_rf_sub500',
    regionalEntity: 'RF',
    besAssetId: 'BCA-SUB500-001',
    osFirmwareVersion: 'SIPROTEC 5 FW 9.60',
    softwareInventory: ['DIGSI-5-Agent'],
    logicalPorts: ['TCP/20000-DNP3', 'TCP/22-SSH-UNAUTH'],
    expectedBaselineSha256: sha256Hex('BCA-SUB500-001:GOLDEN'),
    observedBaselineSha256: sha256Hex('BCA-SUB500-001:DRIFTED-PORT22'),
    changeAuthorized: false,
    testEnvValidated: false,
    isTransientCyberAsset: true,
    tcaMalwareScanPassed: false,
    tcaAvSignatureAgeDays: 19,
    daysSinceLastActiveMonitor: 40,
    status: 'PENDING_APPROVAL',
    certificate: null,
    createdBy: 'usr_oteng',
    createdAt: nowIso,
  };
  rfDriftBsl.evaluation = evaluateBaselineChange(rfDriftBsl, 'MEDIUM');
  state.baselines.push(weccBsl, rfDriftBsl);

  // Seed CIP-008 1-Hour E-ISAC Incident (overdue 90m on RF Substation)
  const rfIncident = {
    id: 'inc_rf_eisac_01',
    facilityId: 'fac_rf_sub500',
    regionalEntity: 'RF',
    title: 'Unauthorized DNP3 command frame observed at ESP-RF500-002 firewall ingress',
    classification: 'REPORTABLE_CYBER_INCIDENT',
    affectedAssetId: 'BCA-SUB500-001',
    determinedAt: ninetyMinutesAgoIso,
    reportedToEisacAt: null,
    eisacRefNumber: null,
    cisaRefNumber: null,
    containmentSummary: 'Isolated substation remote jump host pending CIP-008 E-ISAC & CISA filing',
    status: 'OPEN',
    certificate: null,
    createdBy: 'usr_oteng',
    createdAt: ninetyMinutesAgoIso,
  };
  rfIncident.sla = evaluateCip008IncidentSla(rfIncident);
  state.incidents.push(rfIncident);

  // Seed CIP-013 Supply Chain Vendor (1 approved on WECC, 1 missing clauses on ERCOT)
  const weccVendor = {
    id: 'vnd_sel_wecc',
    facilityId: 'fac_wecc_cc',
    regionalEntity: 'WECC',
    vendorName: 'Schweitzer Grid Protection Systems Inc.',
    productLine: 'SEL-421 Protective Relays & RTAC Controllers',
    incidentNotificationClause: true,
    coordinatedResponseClause: true,
    accessRevocationNoticeClause: true,
    vulnDisclosureClause: true,
    softwareIntegrityClause: true,
    vendorRemoteAccessClause: true,
    status: 'APPROVED',
    certificate: null,
    approvedBy: 'usr_cipsm',
    approvedAt: nowIso,
    createdBy: 'usr_oteng',
    createdAt: nowIso,
  };
  weccVendor.evaluation = evaluateSupplyChainVendor(weccVendor);
  weccVendor.certificate = signCertificate(state, 'NCSC1', {
    vendorId: weccVendor.id,
    facilityId: weccVendor.facilityId,
    vendorName: weccVendor.vendorName,
    productLine: weccVendor.productLine,
    score: weccVendor.evaluation.score,
  }).token;

  const ercotVendor = {
    id: 'vnd_bess_ercot',
    facilityId: 'fac_ercot_bess',
    regionalEntity: 'TEXAS_RE',
    vendorName: 'Helios Grid-Forming Inverter Corp.',
    productLine: 'BESS Power Conversion & EMS Controller',
    incidentNotificationClause: true,
    coordinatedResponseClause: true,
    accessRevocationNoticeClause: false,
    vulnDisclosureClause: true,
    softwareIntegrityClause: false,
    vendorRemoteAccessClause: false,
    status: 'PENDING_REVIEW',
    certificate: null,
    createdBy: 'usr_oteng',
    createdAt: nowIso,
  };
  ercotVendor.evaluation = evaluateSupplyChainVendor(ercotVendor);
  state.vendors.push(weccVendor, ercotVendor);

  // Seed 6-Year AES-256-GCM BCSI RSAW Vault Evidence
  storeVaultDocument(
    state,
    {
      facilityId: 'fac_wecc_cc',
      regionalEntity: 'WECC',
      artifactType: 'CIP011_BCSI_NETWORK_TOPOLOGY',
      title: 'WECC RC Control Center ESP-WECC-001 Architecture & RSAW Evidence Package',
      content: JSON.stringify({
        ncrId: 'NCR01482',
        espId: 'ESP-WECC-001',
        impactRating: 'HIGH',
        eacmsCount: 14,
        pacsCount: 8,
        bcsiClassification: 'PROTECTED_BES_CYBER_SYSTEM_INFORMATION',
      }),
    },
    { id: 'usr_cipsm' }
  );

  // Seed Zero-Leakage Regional Entity Auditor Portal Invite (PIN: NERC-ERO-2026)
  state.portalInvites.push({
    id: 'inv_wecc_auditor',
    facilityId: 'fac_wecc_cc',
    regionalEntity: 'WECC',
    recipientName: 'WECC Regional Entity Audit Team',
    portalRole: 'REGIONAL_ENTITY_AUDITOR',
    pinHash: hashSecretPin('NERC-ERO-2026'),
    status: 'ACTIVE',
    expiresAt: expires12m,
    createdBy: 'usr_cipsm',
    createdAt: nowIso,
  });

  appendAudit(state, {
    action: 'FACTORY_BOOTSTRAPPED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    regionScope: 'ALL',
    resourceType: 'system',
    resourceId: 'nercforge',
    summary: 'Initialized NERCForge NERC CIP v5/v7/v8 BES Cyber Asset Compliance Studio with 3 grid facilities',
  });

  return state;
}

module.exports = { createInitialState };
