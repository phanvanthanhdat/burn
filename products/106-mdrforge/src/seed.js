'use strict';

const {
  sha256Hex,
  hashSecretPin,
  ensureSigningKeys,
  ensurePortalSecret,
  appendAudit,
} = require('./security');
const { computeGtin14CheckDigit } = require('./mdr-engine');
const {
  createDevice,
  createRiskHazard,
  certifyRiskHazard,
  createSoftwareRelease,
  certifySoftwareRelease,
  createVigilanceReport,
  createPsur,
  certifyPsur,
  createClinicalEvaluation,
  certifyClinicalEvaluation,
  certifyDeviceTechFile,
  createPortalInvite,
  storeDeviceEvidence,
} = require('./compliance-engine');

function makeValidGtin14(prefix13) {
  return `${prefix13}${computeGtin14CheckDigit(prefix13)}`;
}

function buildInitialState() {
  const apiKeys = [
    {
      id: 'usr_admin_01',
      name: 'Alex Morgan (Platform Admin)',
      role: 'ADMIN',
      regionScope: 'ALL',
      keyHash: sha256Hex('mdr_adm_demo_001'),
      esigPinHash: hashSecretPin('111111'),
      active: true,
    },
    {
      id: 'usr_prrc_02',
      name: 'Dr. Hannah Lindner (PRRC Art. 15)',
      role: 'PRRC_REGULATORY_LEAD',
      regionScope: 'ALL',
      keyHash: sha256Hex('mdr_prrc_demo_002'),
      esigPinHash: hashSecretPin('222222'),
      active: true,
    },
    {
      id: 'usr_qms_03',
      name: 'Marcus Chen (VP QMS & Regulatory)',
      role: 'QMS_QUALITY_DIRECTOR',
      regionScope: 'ALL',
      keyHash: sha256Hex('mdr_qms_demo_003'),
      esigPinHash: hashSecretPin('333333'),
      active: true,
    },
    {
      id: 'usr_eng_04',
      name: 'Elena Rossi (Sr. RA/QA Engineer)',
      role: 'RA_QA_ENGINEER',
      regionScope: 'ALL',
      keyHash: sha256Hex('mdr_eng_demo_004'),
      esigPinHash: hashSecretPin('444444'),
      active: true,
    },
    {
      id: 'usr_eu_05',
      name: 'Lukas Weber (EU Market Liaison)',
      role: 'EU_MARKET_LIAISON',
      regionScope: 'EU_EMEA',
      keyHash: sha256Hex('mdr_eu_demo_005'),
      esigPinHash: hashSecretPin('555555'),
      active: true,
    },
    {
      id: 'usr_aud_06',
      name: 'Sofia Patel (Internal QMS Auditor)',
      role: 'AUDITOR',
      regionScope: 'ALL',
      keyHash: sha256Hex('mdr_aud_demo_006'),
      esigPinHash: hashSecretPin('666666'),
      active: true,
    },
  ];

  const state = {
    meta: { product: 'MDRForge', schemaVersion: 1, seededAt: new Date().toISOString() },
    apiKeys,
    signingKeys: [],
    portalSecret: null,
    revokedJtis: [],
    governance: {
      inspectionFreeze: { active: false, reason: '', updatedBy: null, updatedAt: null },
      lastRadarRunAt: null,
      latestPosture: null,
    },
    devices: [],
    controls: [],
    risks: [],
    softwareReleases: [],
    vigilanceReports: [],
    psurs: [],
    clinicalEvaluations: [],
    waivers: [],
    portalInvites: [],
    reviewerObservations: [],
    webhooks: [],
    webhookDeliveries: [],
    vault: null,
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);

  const eng = apiKeys[3];
  const prrc = apiKeys[1];

  // Device 1: CardioSense AI ECG SaMD v3.2 (EU_EMEA, Class IIb Rule 11(b), FDA 510(k), FULLY CERTIFIED PASS)
  createDevice(
    state,
    {
      id: 'dev_cardio_001',
      name: 'CardioSense AI ECG SaMD',
      version: '3.2.0',
      manufacturerName: 'CardioSense MedTech GmbH',
      euAuthorizedRep: 'CardioSense MedTech GmbH (EU Manufacturer)',
      prrcName: 'Dr. Hannah Lindner (PRRC)',
      notifiedBodyId: 'NB-0123 (TÜV SÜD Product Service)',
      emdnCode: 'Z12050180',
      fdaProductCode: 'DPS',
      predicateDevice: 'K231405 (Cleared ECG Arrhythmia SaMD)',
      region: 'EU_EMEA',
      udiDi: makeValidGtin14('0401234567890'),
      basicUdiDi: '40123456CARDIO32AB',
      eudamedSrn: 'DE-MF-000018472',
      fdaSubmissionId: 'K251842',
      isSamd: true,
      isActive: true,
      seriousDeteriorationRisk: true,
      diagnosticDecisionImpact: 'DIAGNOSE_TREAT_CRITICAL',
      initialControlStatus: 'IMPLEMENTED',
    },
    eng
  );

  const r1 = createRiskHazard(
    state,
    {
      id: 'rsk_cardio_001',
      deviceId: 'dev_cardio_001',
      hazardCode: 'HZ-ECG-01',
      hazardTitle: 'False-negative AFib arrhythmia detection under noisy lead artifact',
      hazardousSituation: 'Clinician delays anticoagulation review due to missed AFib flag',
      harm: 'Delayed therapeutic intervention',
      preSeverity: 4,
      preProbability: 3,
      postSeverity: 3,
      postProbability: 1,
      riskControlMeasure: 'Signal-quality index (SQI) gate rejects noisy waveforms & alerts clinician',
      verificationEvidenceRef: 'VTP-ECG-SQI-3.2',
      mitigationVerified: true,
      benefitRiskAccepted: true,
    },
    eng
  );
  certifyRiskHazard(state, r1.id, { esigPin: '222222', signatureMeaning: 'RESIDUAL_RISK_ACCEPTED' }, prrc);

  const sw1 = createSoftwareRelease(
    state,
    {
      id: 'swr_cardio_320',
      deviceId: 'dev_cardio_001',
      version: '3.2.0-rc4',
      srsRef: 'SRS-CARDIO-3.2',
      architectureRef: 'SAD-CARDIO-3.2',
      verificationPassPct: 100,
      soupComponents: [
        { id: 'soup_fft', name: 'kissfft-dsp', version: '1.3.1', cveId: null, criticalCveOpen: false, mitigated: true },
        { id: 'soup_tls', name: 'openssl-fips', version: '3.0.14', cveId: null, criticalCveOpen: false, mitigated: true },
      ],
    },
    eng
  );
  certifySoftwareRelease(state, sw1.id, { esigPin: '222222', signatureMeaning: 'SOFTWARE_RELEASE_APPROVED' }, prrc);

  const psur1 = createPsur(
    state,
    {
      id: 'psr_cardio_2026',
      deviceId: 'dev_cardio_001',
      periodLabel: '2026-ANNUAL',
      unitsDistributed: 14800,
      complaintRatePpm: 42,
      benefitRiskUnchanged: true,
      pmcfSummary: '12-month multicenter PMCF registry (n=1,420) confirmed 99.1% sensitivity.',
    },
    eng
  );
  certifyPsur(state, psur1.id, { esigPin: '222222', signatureMeaning: 'PSUR_APPROVED' }, prrc);

  const cer1 = createClinicalEvaluation(
    state,
    {
      id: 'cer_cardio_320',
      deviceId: 'dev_cardio_001',
      cerVersion: 'CER-3.2-2026',
      predicateDevice: 'K231405',
      equivalenceEstablished: true,
      clinicalLiteratureCount: 28,
      pmcfPlanRef: 'PMCF-2026-ECG',
    },
    eng
  );
  certifyClinicalEvaluation(state, cer1.id, { esigPin: '222222', signatureMeaning: 'CER_APPROVED' }, prrc);

  certifyDeviceTechFile(
    state,
    'dev_cardio_001',
    { esigPin: '222222', signatureMeaning: 'TECHNICAL_FILE_RELEASED' },
    prrc
  );

  storeDeviceEvidence(
    state,
    {
      deviceId: 'dev_cardio_001',
      artifactType: 'EU_DECLARATION_OF_CONFORMITY',
      title: 'Signed EU Declaration of Conformity — CardioSense AI ECG SaMD v3.2',
      content: 'EU MDR (EU 2017/745) Annex IV Declaration of Conformity certified by PRRC Dr. Hannah Lindner.',
    },
    prrc
  );

  // Device 2: NeuroPulse Implantable Stimulator Gen-4 (US_FDA, Class III Implantable, IEC 62304 Class C, BLOCKED)
  createDevice(
    state,
    {
      id: 'dev_neuro_002',
      name: 'NeuroPulse Implantable Stimulator Gen-4',
      version: '4.0.0-beta',
      manufacturerName: 'NeuroPulse BioSystems Inc.',
      euAuthorizedRep: 'MedRep Europe B.V. (NL-AR-000044192)',
      prrcName: 'Dr. Hannah Lindner (PRRC)',
      notifiedBodyId: 'NB-2797 (BSI Group Netherlands)',
      emdnCode: 'J020201',
      fdaProductCode: 'GZB',
      predicateDevice: 'P190024 (Implantable Neurostimulator)',
      region: 'US_FDA',
      udiDi: makeValidGtin14('0088491234567'),
      basicUdiDi: '08849123NEURO40CD',
      eudamedSrn: 'NL-AR-000044192',
      fdaSubmissionId: 'P250041',
      isImplantable: true,
      isActive: true,
      isLifeSustaining: true,
      deathOrIrreversibleRisk: true,
      hasSoftware: true,
      affectedFieldUnits: 420,
      marketHoldDays: 14,
      initialControlStatus: 'GAP',
    },
    eng
  );

  createRiskHazard(
    state,
    {
      id: 'rsk_neuro_001',
      deviceId: 'dev_neuro_002',
      hazardCode: 'HZ-IMP-01',
      hazardTitle: 'Unintended BLE telemetry session causing stimulation amplitude drift',
      hazardousSituation: 'Unauthorized wireless command alters pulse amplitude beyond therapeutic envelope',
      harm: 'Irreversible neurological injury',
      preSeverity: 5,
      preProbability: 3,
      postSeverity: 5,
      postProbability: 3,
      riskControlMeasure: 'Pending mutual-authenticated BLE pairing & hardware current limiter verification',
      mitigationVerified: false,
      benefitRiskAccepted: false,
    },
    eng
  );

  createSoftwareRelease(
    state,
    {
      id: 'swr_neuro_400',
      deviceId: 'dev_neuro_002',
      version: '4.0.0-beta.1',
      srsRef: 'SRS-NEURO-4.0',
      architectureRef: 'SAD-NEURO-4.0',
      verificationPassPct: 88,
      soupComponents: [
        {
          id: 'soup_ble',
          name: 'nimble-ble-stack',
          version: '1.5.0',
          cveId: 'CVE-2026-41082',
          criticalCveOpen: true,
          mitigated: false,
          mitigationNote: 'Patch upgrade pending verification',
        },
      ],
    },
    eng
  );

  // Overdue 10-day Art. 87 Vigilance incident (14 days ago)
  createVigilanceReport(
    state,
    {
      id: 'vig_neuro_001',
      deviceId: 'dev_neuro_002',
      category: 'DEATH_OR_UNANTICIPATED_SERIOUS_DETERIORATION',
      summary: 'Implantable battery impedance spike observed in clinical follow-up cohort unit',
      awareAt: new Date(Date.now() - 14 * 24 * 3600 * 1000).toISOString(),
      fscaRequired: true,
      submittedToCompetentAuthority: false,
    },
    eng
  );

  // Demo Zero-Leakage External Portal Invite for Notified Body Auditor (scoped ONLY to dev_cardio_001)
  createPortalInvite(
    state,
    {
      id: 'minv_nb_001',
      organization: 'TÜV SÜD Product Service GmbH (NB 0123)',
      reviewerName: 'Dr. Katrin Vogel (Lead MDR Assessor)',
      reviewerRole: 'NOTIFIED_BODY_AUDITOR',
      deviceIds: ['dev_cardio_001'],
      pin: 'MDR-2026',
    },
    prrc
  );

  appendAudit(state, {
    action: 'SYSTEM_SEEDED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    regionScope: 'ALL',
    resourceType: 'system',
    resourceId: 'mdrforge',
    summary: 'Seeded MDRForge with CardioSense AI ECG SaMD (PASS) and NeuroPulse Gen-4 Implantable (BLOCKED)',
  });

  return state;
}

module.exports = { buildInitialState, makeValidGtin14 };
