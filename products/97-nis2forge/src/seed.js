'use strict';

const { ensureSigningKeys, appendAudit, hashPin } = require('./security');
const { ensureVault, storeVaultDocument } = require('./vault-engine');
const { makeValidLei } = require('./nis2-engine');
const {
  registerEntity,
  createArt21Assessment,
  verifyArt21Assessment,
  registerBoardMember,
  createBoardResolution,
  certifyBoardResolution,
  createCsirtIncident,
  advanceCsirtIncidentStage,
  certifyCsirtIncidentClosure,
  registerSupplier,
  createPortalInvite,
} = require('./compliance-engine');

const DEMO_API_KEYS = [
  { key: 'nis2_adm_demo_001', id: 'usr_admin', name: 'Group NIS2 Admin', role: 'ADMIN', memberStateScope: 'ALL' },
  { key: 'nis2_ciso_demo_001', id: 'usr_ciso', name: 'Dr. Katrin Weber (CISO)', role: 'CISO', memberStateScope: 'ALL' },
  { key: 'nis2_off_demo_001', id: 'usr_officer', name: 'Marc Laurent (NIS2 Officer)', role: 'NIS2_OFFICER', memberStateScope: 'ALL' },
  { key: 'nis2_soc_demo_001', id: 'usr_soc', name: 'Sven Lindqvist (SOC Lead)', role: 'SOC_LEAD', memberStateScope: 'ALL' },
  { key: 'nis2_de_demo_001', id: 'usr_de_bsi', name: 'Lukas Meyer (DE BSI Liaison)', role: 'DE_BSI_LIAISON', memberStateScope: 'DE' },
  { key: 'nis2_aud_demo_001', id: 'usr_auditor', name: 'Elena Rossi (External Auditor)', role: 'AUDITOR', memberStateScope: 'ALL' },
];

function createSeededState() {
  const state = {
    schemaVersion: '1.0.0',
    createdAt: new Date().toISOString(),
    apiKeys: DEMO_API_KEYS.map((k) => ({ ...k })),
    entities: [],
    assessments: [],
    boardMembers: [],
    boardResolutions: [],
    incidents: [],
    suppliers: [],
    waivers: [],
    journalEntries: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    governance: {
      freezes: [],
      lastRadarRunAt: null,
      radarHistory: [],
    },
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensureVault(state);

  const ciso = DEMO_API_KEYS[1];
  const officer = DEMO_API_KEYS[2];
  const soc = DEMO_API_KEYS[3];

  const now = Date.now();
  const daysAgo = (d) => new Date(now - d * 86400 * 1000).toISOString();
  const hoursAgo = (h) => new Date(now - h * 3600 * 1000).toISOString();

  // 1. DE Essential Entity (Cloud & Data Centre — Annex I Large -> ESSENTIAL, fully compliant PASS)
  const deEntity = registerEntity(
    state,
    {
      id: 'ent_cloud_de',
      name: 'RheinCloud Infrastructure GmbH',
      lei: makeValidLei('529900RHEINCLOUD01'),
      memberState: 'DE',
      mainEstablishmentMs: 'DE',
      sector: 'DIGITAL_INFRASTRUCTURE',
      subsector: 'CLOUD_COMPUTING',
      employees: 420,
      annualTurnoverEurCents: '14000000000', // EUR 140M -> 2% = EUR 2.8M < EUR 10M floor -> maxFine = EUR 10M
      balanceSheetEurCents: '9200000000',
      art27RegistryFiled: true,
      art27RegistryRef: 'BSI-NIS2-DE-2026-00419',
      ipRanges: ['198.51.100.0/24', '2001:db8:de::/48'],
      internalNotes: 'CONFIDENTIAL_BOARD_NOTE: BSI pre-audit readiness confirmed',
    },
    ciso
  );

  const deAsm = createArt21Assessment(
    state,
    {
      entityId: deEntity.id,
      cycleLabel: '2026-Q4',
      controls: {
        ART21_2_A: { status: 'PASS', evidenceRef: 'ISMS-POL-2026' },
        ART21_2_B: { status: 'PASS', evidenceRef: 'SOC-IR-RUNBOOK-v4' },
        ART21_2_C: { status: 'PASS', evidenceRef: 'DR-TEST-2026-10' },
        ART21_2_D: { status: 'PASS', evidenceRef: 'TPRM-MATRIX-2026' },
        ART21_2_E: { status: 'PASS', evidenceRef: 'SSDLC-CVD-POL' },
        ART21_2_F: { status: 'PASS', evidenceRef: 'ISO27001-AUDIT-2026' },
        ART21_2_G: { status: 'PASS', evidenceRef: 'PHISH-SIM-98PCT' },
        ART21_2_H: { status: 'PASS', evidenceRef: 'KMS-AES256-TLS13' },
        ART21_2_I: { status: 'PASS', evidenceRef: 'IAM-JML-QUARTERLY' },
        ART21_2_J: { status: 'PASS', evidenceRef: 'FIDO2-MFA-ALL' },
      },
    },
    ciso
  );
  verifyArt21Assessment(state, deAsm.id, officer);

  const deDir = registerBoardMember(
    state,
    {
      entityId: deEntity.id,
      fullName: 'Dr. Hans-Peter Richter',
      title: 'Chief Executive Officer',
      email: 'richter@rheincloud.de',
      lastTrainingCompletedAt: daysAgo(45),
      trainingCourseRef: 'BSI-NIS2-ART20-2026',
      liabilityAcknowledged: true,
    },
    officer
  );
  const deRes = createBoardResolution(
    state,
    {
      entityId: deEntity.id,
      resolutionRef: 'BRD-DE-2026-11',
      approvedBudgetEurCents: '45000000',
      summary: 'Annual Management Body approval of Art. 21(2) measures and IR 2024/2690 controls',
    },
    ciso
  );
  certifyBoardResolution(state, deRes.id, officer);

  registerSupplier(
    state,
    {
      entityId: deEntity.id,
      name: 'EuroIX Fiber Transit AG',
      serviceCategory: 'NETWORK_TRANSIT',
      criticality: 'CRITICAL',
      country: 'DE',
      hasSecuritySlaClause: true,
      hasIncidentNotify24hClause: true,
      iso27001OrSoc2Verified: true,
      reviewStatus: 'VERIFIED',
      lastReviewedAt: daysAgo(20),
    },
    officer
  );

  // Closed & certified historical Art. 23 incident for DE
  const deInc = createCsirtIncident(
    state,
    {
      entityId: deEntity.id,
      title: 'BGP Route Leak Mitigated at Frankfurt PoP',
      vector: 'DDoS_BGP',
      awareAt: daysAgo(18),
      serviceDowntimeMinutes: 65,
      affectedUsers: 1400,
      maliciousSuspected: true,
      crossBorderImpact: true,
      remediationReserveEurCents: '12000000',
      iocs: ['AS64512-hijack-prefix'],
    },
    soc
  );
  advanceCsirtIncidentStage(state, deInc.id, { stage: 'EARLY_WARNING', submittedAt: daysAgo(17.7) }, soc);
  advanceCsirtIncidentStage(state, deInc.id, { stage: 'INCIDENT_NOTIFICATION', submittedAt: daysAgo(16.5) }, soc);
  advanceCsirtIncidentStage(state, deInc.id, { stage: 'RECIPIENT_ADVISORY', submittedAt: daysAgo(16.2) }, soc);
  advanceCsirtIncidentStage(state, deInc.id, { stage: 'FINAL_REPORT', submittedAt: daysAgo(5) }, soc);
  certifyCsirtIncidentClosure(state, deInc.id, officer);

  // 2. NL Important Entity (Annex II Manufacturing — Medium -> IMPORTANT, fully compliant PASS)
  const nlEntity = registerEntity(
    state,
    {
      id: 'ent_mfg_nl',
      name: 'Delft Precision MedTech B.V.',
      lei: makeValidLei('724500DELFTMEDTC02'),
      memberState: 'NL',
      mainEstablishmentMs: 'NL',
      sector: 'MANUFACTURING',
      subsector: 'MEDICAL_DEVICES',
      employees: 135,
      annualTurnoverEurCents: '2800000000', // EUR 28M -> IMPORTANT, maxFine EUR 7M
      balanceSheetEurCents: '1900000000',
      art27RegistryFiled: true,
      art27RegistryRef: 'NCSC-NL-NIS2-2026-0881',
      ipRanges: ['203.0.113.0/24'],
    },
    ciso
  );
  const nlAsm = createArt21Assessment(state, { entityId: nlEntity.id, cycleLabel: '2026-Q4' }, ciso);
  verifyArt21Assessment(state, nlAsm.id, officer);
  registerBoardMember(
    state,
    {
      entityId: nlEntity.id,
      fullName: 'Anouk van der Berg',
      title: 'Managing Director',
      email: 'anouk@delftmedtech.nl',
      lastTrainingCompletedAt: daysAgo(30),
      liabilityAcknowledged: true,
    },
    officer
  );
  const nlRes = createBoardResolution(
    state,
    {
      entityId: nlEntity.id,
      resolutionRef: 'BRD-NL-2026-09',
      approvedBudgetEurCents: '18000000',
    },
    ciso
  );
  certifyBoardResolution(state, nlRes.id, officer);

  // 3. FR Essential Entity (Annex I Health — Large -> ESSENTIAL, BLOCKED due to expired board training, unverified Art. 21, overdue 24h CSIRT alert & unreviewed critical supplier)
  const frEntity = registerEntity(
    state,
    {
      id: 'ent_health_fr',
      name: 'Clinique Lumière Diagnostics SAS',
      lei: makeValidLei('969500CLINIQUELM03'),
      memberState: 'FR',
      mainEstablishmentMs: 'FR',
      sector: 'HEALTH',
      subsector: 'HEALTHCARE_PROVIDER',
      employees: 680,
      annualTurnoverEurCents: '62000000000', // EUR 620M -> 2% = EUR 12.4M > EUR 10M floor!
      balanceSheetEurCents: '48000000000',
      art27RegistryFiled: true,
      art27RegistryRef: 'ANSSI-NIS2-FR-2026-7712',
      internalNotes: 'INTERNAL_COUNSEL_ONLY: Active ANSSI remediation sprint',
    },
    ciso
  );

  // Failing Art. 21 assessment (ART21_2_J MFA failing)
  createArt21Assessment(
    state,
    {
      entityId: frEntity.id,
      cycleLabel: '2026-Q4',
      controls: {
        ART21_2_J: { status: 'FAIL', notes: 'Legacy PACS workstations lack hardware MFA' },
      },
    },
    soc
  );

  // Expired board director (>365 days ago)
  registerBoardMember(
    state,
    {
      entityId: frEntity.id,
      fullName: 'Jean-Luc Moreau',
      title: 'Directeur Général',
      email: 'jl.moreau@cliniquelumiere.fr',
      lastTrainingCompletedAt: daysAgo(410),
      liabilityAcknowledged: false,
    },
    officer
  );

  // Active overdue Art. 23 Significant Incident (aware 30 hours ago, 24h Early Warning overdue!)
  createCsirtIncident(
    state,
    {
      entityId: frEntity.id,
      title: 'Ransomware Encryption on Imaging Subnetwork',
      vector: 'RANSOMWARE',
      awareAt: hoursAgo(30),
      financialLossEurCents: '85000000', // EUR 850k > EUR 500k threshold
      serviceDowntimeMinutes: 240,
      affectedUsers: 4200,
      unauthorizedExfiltration: true,
      maliciousSuspected: true,
      crossBorderImpact: false,
      remediationReserveEurCents: '85000000',
      iocs: ['sha256:deadbeefcafebabe0011', '185.220.101.99'],
    },
    soc
  );

  const frSupplier = registerSupplier(
    state,
    {
      entityId: frEntity.id,
      name: 'MedArchive Legacy Managed IT SARL',
      serviceCategory: 'MANAGED_IT',
      criticality: 'CRITICAL',
      country: 'FR',
      hasSecuritySlaClause: false,
      hasIncidentNotify24hClause: false,
      iso27001OrSoc2Verified: false,
      reviewStatus: 'PENDING',
    },
    officer
  );

  // Seed encrypted vault evidence documents
  storeVaultDocument(
    state,
    {
      entityId: deEntity.id,
      memberState: 'DE',
      docType: 'ART21_ISO27001_AUDIT_REPORT',
      title: 'RheinCloud 2026 ISO 27001 & IR 2024/2690 Conformity Pack',
      content: JSON.stringify({ entity: deEntity.id, scope: 'DE-FRA1', result: 'PASS', controls: 10 }),
      legalHold: true,
      legalHoldReason: 'BSI 7-Year Supervisory Retention Hold',
    },
    ciso
  );

  // Seed External Partner Portal Invites (with known demo PINs for studio/testing)
  const supplierInvite = createPortalInvite(
    state,
    {
      entityId: frEntity.id,
      supplierId: frSupplier.id,
      partnerRole: 'DIRECT_SUPPLIER',
      partnerName: 'MedArchive Legacy Managed IT SARL',
      partnerEmail: 'security@medarchive.fr',
      pin: 'SUP-2026-FR',
    },
    officer
  );

  const csirtInvite = createPortalInvite(
    state,
    {
      entityId: deEntity.id,
      partnerRole: 'CSIRT_NCA',
      partnerName: 'BSI CERT-Bund Liaison',
      partnerEmail: 'cert-bund@bsi.bund.de',
      pin: 'BSI-2026-DE',
    },
    ciso
  );

  const directorInvite = createPortalInvite(
    state,
    {
      entityId: deEntity.id,
      directorId: deDir.id,
      partnerRole: 'BOARD_DIRECTOR',
      partnerName: 'Dr. Hans-Peter Richter',
      partnerEmail: 'richter@rheincloud.de',
      pin: 'BRD-2026-DE',
    },
    officer
  );

  // Keep deterministic invite IDs for demo docs/tests
  const supInvObj = state.portalInvites.find((i) => i.id === supplierInvite.id);
  if (supInvObj) {
    supInvObj.id = 'inv_supplier_fr';
    supInvObj.pinHash = hashPin('SUP-2026-FR');
  }
  const csirtInvObj = state.portalInvites.find((i) => i.id === csirtInvite.id);
  if (csirtInvObj) {
    csirtInvObj.id = 'inv_csirt_de';
    csirtInvObj.pinHash = hashPin('BSI-2026-DE');
  }
  const dirInvObj = state.portalInvites.find((i) => i.id === directorInvite.id);
  if (dirInvObj) {
    dirInvObj.id = 'inv_director_de';
    dirInvObj.pinHash = hashPin('BRD-2026-DE');
  }

  appendAudit(state, 'SEED_STATE_INITIALIZED', { id: 'system', role: 'SYSTEM', memberStateScope: 'ALL' }, {
    entities: state.entities.length,
    directive: 'EU 2022/2555',
  });

  return state;
}

module.exports = {
  DEMO_API_KEYS,
  createSeededState,
};
