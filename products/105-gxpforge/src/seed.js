'use strict';

const { ensureSigningKeys, hashPin, appendAudit } = require('./security');
const { ensureVault, storeVaultDocument } = require('./vault-engine');
const {
  createSystem,
  createProtocol,
  approveProtocol,
  createCapa,
  updateCapa,
  closeCapa,
  createChangeControl,
  approveChangeControl,
  createPeriodicReview,
  certifyPeriodicReview,
  createSupplierAudit,
  certifySupplierAudit,
  certifyVsr,
  createPortalInvite,
} = require('./compliance-engine');

function createInitialState() {
  const users = [
    {
      id: 'usr_adm_001',
      name: 'Dr. Elena Vance (QA Admin)',
      role: 'ADMIN',
      siteScope: 'ALL',
      apiKey: 'gxp_adm_demo_001',
      esigPinHash: hashPin('111111'),
    },
    {
      id: 'usr_qa_002',
      name: 'Marcus Sterling, PhD (QA Validation Lead)',
      role: 'QA_VALIDATION_LEAD',
      siteScope: 'ALL',
      apiKey: 'gxp_qa_demo_002',
      esigPinHash: hashPin('222222'),
    },
    {
      id: 'usr_csv_003',
      name: 'Claire Lindqvist (CSV System Owner)',
      role: 'SYSTEM_OWNER_CSV',
      siteScope: 'ALL',
      apiKey: 'gxp_csv_demo_003',
      esigPinHash: hashPin('333333'),
    },
    {
      id: 'usr_eng_004',
      name: 'David Chen (Validation Engineer)',
      role: 'VALIDATION_ENGINEER',
      siteScope: 'ALL',
      apiKey: 'gxp_eng_demo_004',
      esigPinHash: hashPin('444444'),
    },
    {
      id: 'usr_site_005',
      name: 'Hannah Abbott (Boston Biologics Site QA)',
      role: 'SITE_QA_LIAISON',
      siteScope: 'BOSTON_BIOLOGICS',
      apiKey: 'gxp_site_demo_005',
      esigPinHash: hashPin('555555'),
    },
    {
      id: 'usr_aud_006',
      name: 'Julian Mercer (Internal GxP Auditor)',
      role: 'AUDITOR',
      siteScope: 'ALL',
      apiKey: 'gxp_aud_demo_006',
      esigPinHash: hashPin('666666'),
    },
  ];

  const state = {
    meta: {
      product: 'GxPForge',
      version: '1.0.0',
      standards: ['FDA 21 CFR Part 11', 'EU GMP Annex 11', 'GAMP 5 (2nd Ed.)', 'FDA CSA', 'ALCOA+'],
      createdAt: new Date().toISOString(),
    },
    users,
    systems: [],
    controls: [],
    protocols: [],
    capas: [],
    changeControls: [],
    periodicReviews: [],
    supplierAudits: [],
    waivers: [],
    radarSnapshots: [],
    portalInvites: [],
    portalObservations: [],
    webhooks: [],
    webhookDeliveries: [],
    governance: {
      inspectionFreeze: {
        active: false,
        reason: null,
        updatedAt: null,
        updatedBy: null,
      },
      lastRadarRunAt: null,
    },
    security: {},
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensureVault(state);

  const eng = users[3]; // VALIDATION_ENGINEER (creator/executor)
  const qa = users[1];  // QA_VALIDATION_LEAD (independent dual-control approver)

  // System 1: BioCore LIMS Cloud — Fully Validated & Released (PASS + GXVS1)
  createSystem(
    state,
    {
      id: 'sys_lims_001',
      name: 'BioCore LIMS Cloud',
      version: '4.2.1',
      siteScope: 'BOSTON_BIOLOGICS',
      intendedUse: 'GMP sterile biologics batch release testing, stability records & CoA electronic signatures',
      vendorName: 'LabVantage BioCloud Inc.',
      fdaFei: '3014829104',
      dunsNumber: '084729104',
      eudraSiteId: 'EU-IE-GMP4821',
      gxpDomain: 'GMP',
      gampCategory: 'CAT_4',
      directPatientSafetyImpact: true,
      directProductQualityImpact: true,
      electronicRecordsPart11: true,
      electronicSignaturesPart11: true,
      cloudSaasVendor: true,
      dailyClinicalBurnCents: 3500000,
      batchValueCents: 28000000,
    },
    eng
  );

  for (const ctl of state.controls.filter((c) => c.systemId === 'sys_lims_001')) {
    ctl.status = 'IMPLEMENTED';
    ctl.evidenceRef = `VAL-EVID-${ctl.code}-2026`;
    ctl.notes = 'Verified during BioCore LIMS v4.2.1 GAMP 5 CSA qualification';
  }

  // IQ, OQ, PQ Protocols authored/executed by eng, QA-approved by qa (with 21 CFR §11.200 esigPin)
  const iq1 = createProtocol(
    state,
    {
      id: 'prt_lims_iq_001',
      systemId: 'sys_lims_001',
      phase: 'IQ',
      protocolNumber: 'VAL-IQ-2026-001',
      title: 'BioCore LIMS v4.2.1 Cloud Tenant & TLS/DB Installation Qualification',
      testCases: [
        {
          tcId: 'IQ-TC-001',
          ursId: 'URS-INFRA-01',
          description: 'Verify hardened container digest, UTC NTP sync & TLS 1.3 cipher suite',
          expectedResult: 'Container SHA-256 matches release manifest; NTP offset <50ms',
          actualResult: 'Digest verified; NTP stratum-2 offset 4.2ms',
          stepStatus: 'PASS',
          objectiveEvidenceHash: 'ev_iq_001_sha256',
        },
        {
          tcId: 'IQ-TC-002',
          ursId: 'URS-ARCH-02',
          description: 'Verify encrypted PostgreSQL WAL backup and 10-year WORM archive bucket',
          expectedResult: 'AES-256 encryption active; Object Lock Compliance Mode 10y confirmed',
          actualResult: 'Verified AES-256-GCM & 10-year retention policy',
          stepStatus: 'PASS',
          objectiveEvidenceHash: 'ev_iq_002_sha256',
        },
      ],
    },
    eng
  );
  approveProtocol(state, iq1.id, { esigPin: '222222', signatureMeaning: 'QA_APPROVED' }, qa);

  const oq1 = createProtocol(
    state,
    {
      id: 'prt_lims_oq_001',
      systemId: 'sys_lims_001',
      phase: 'OQ',
      protocolNumber: 'VAL-OQ-2026-001',
      title: 'BioCore LIMS 21 CFR Part 11 Audit Trail, RBAC & E-Signature Operational Qualification',
      testCases: [
        {
          tcId: 'OQ-TC-001',
          ursId: 'URS-P11-01',
          description: 'Verify §11.10(e) immutable computer-generated audit trail on assay result edit',
          expectedResult: 'Old value, new value, actor ID, UTC timestamp & reason logged immutably',
          actualResult: 'SHA-256 chained audit event recorded; delete attempt returned HTTP 403',
          stepStatus: 'PASS',
          objectiveEvidenceHash: 'ev_oq_001_sha256',
        },
        {
          tcId: 'OQ-TC-002',
          ursId: 'URS-P11-02',
          description: 'Verify §11.50 & §11.200 dual-component e-signature manifestation on CoA release',
          expectedResult: 'Printed name, UTC timestamp & meaning bound cryptographically; wrong PIN rejected',
          actualResult: 'Ed25519 signature verified; invalid PIN rejected with HTTP 401',
          stepStatus: 'PASS',
          objectiveEvidenceHash: 'ev_oq_002_sha256',
        },
      ],
    },
    eng
  );
  approveProtocol(state, oq1.id, { esigPin: '222222', signatureMeaning: 'QA_APPROVED' }, qa);

  const pq1 = createProtocol(
    state,
    {
      id: 'prt_lims_pq_001',
      systemId: 'sys_lims_001',
      phase: 'PQ',
      protocolNumber: 'VAL-PQ-2026-001',
      title: 'BioCore LIMS End-to-End Biologics Lot Release Performance Qualification',
      testCases: [
        {
          tcId: 'PQ-TC-001',
          ursId: 'URS-GMP-01',
          description: 'Execute end-to-end mAb sterility, endotoxin & potency assay release workflow',
          expectedResult: 'Out-of-specification alert triggers automatically; QA dual-sign releases CoA',
          actualResult: 'OOS quarantine triggered on simulated breach; clean lot released with Ed25519 CoA',
          stepStatus: 'PASS',
          objectiveEvidenceHash: 'ev_pq_001_sha256',
        },
      ],
    },
    eng
  );
  approveProtocol(state, pq1.id, { esigPin: '222222', signatureMeaning: 'QA_APPROVED' }, qa);

  // Historical closed CAPA for BioCore LIMS
  const histCapa = createCapa(
    state,
    {
      id: 'cpa_lims_001',
      systemId: 'sys_lims_001',
      protocolId: oq1.id,
      severity: 'MINOR',
      title: 'Session idle timeout configured at 20 minutes instead of SOP 15-minute limit',
      description: 'Detected during dry-run OQ pre-check; tightened tenant timeout policy prior to formal OQ.',
      rootCauseMethod: '5_WHYS',
      rootCauseSummary: 'Default vendor template shipped with 20m timeout.',
      correctiveAction: 'Set idle session lockout to 15 minutes across all GMP tenants.',
      preventiveAction: 'Added automated configuration baseline check to IQ checklist.',
      effectivenessVerified: true,
      effectivenessEvidence: 'Verified 15m auto-lockout across 3 consecutive QA sessions.',
    },
    eng
  );
  closeCapa(state, histCapa.id, { esigPin: '222222', signatureMeaning: 'CAPA_EFFECTIVENESS_VERIFIED' }, qa);

  // Approved Change Control
  const chg1 = createChangeControl(
    state,
    {
      id: 'chg_lims_001',
      systemId: 'sys_lims_001',
      changeType: 'MINOR_CONFIG',
      title: 'Enable EU Annex 11 English/German PDF CoA Header Template',
      description: 'Non-calculation display label addition for EMA QP batch certification export.',
      impactAssessment: 'No impact on assay calculation, audit trail, or e-signature logic.',
      revalidationRequired: false,
    },
    eng
  );
  approveChangeControl(state, chg1.id, { esigPin: '222222', signatureMeaning: 'CHANGE_APPROVED' }, qa);

  // Certified Annex 11.11 Periodic Review
  const prv1 = createPeriodicReview(
    state,
    {
      id: 'prv_lims_001',
      systemId: 'sys_lims_001',
      reviewPeriodLabel: '2026 Annual Annex 11.11 Periodic Review',
      auditTrailReviewed: true,
      backupRestoreTested: true,
      userAccessRecertified: true,
      deviationTrendAcceptable: true,
      summaryNotes: 'Zero critical data-integrity deviations; 100% backup restore verified in 14 minutes.',
    },
    eng
  );
  certifyPeriodicReview(state, prv1.id, { esigPin: '222222', signatureMeaning: 'PERIODIC_REVIEW_CERTIFIED' }, qa);

  // Qualified GAMP 5 SaaS Supplier Audit
  const sup1 = createSupplierAudit(
    state,
    {
      id: 'sup_lims_001',
      systemId: 'sys_lims_001',
      supplierName: 'LabVantage BioCloud Inc.',
      auditType: 'ONSITE_QMS_AUDIT',
      iso9001Certified: true,
      iso27001Certified: true,
      soc2Type2Reviewed: true,
      qualityAgreementSigned: true,
      outcome: 'QUALIFIED',
    },
    eng
  );
  certifySupplierAudit(state, sup1.id, { esigPin: '222222', signatureMeaning: 'SUPPLIER_QUALIFIED' }, qa);

  // Certify VSR for BioCore LIMS (GXVS1)
  certifyVsr(state, 'sys_lims_001', { esigPin: '222222', signatureMeaning: 'RELEASED_FOR_GXP_USE' }, qa);

  // Store 10-Year Evidence Vault artifact
  storeVaultDocument(
    state,
    {
      systemId: 'sys_lims_001',
      siteScope: 'BOSTON_BIOLOGICS',
      docType: 'VSR_SIGNED_PACKAGE',
      sensitivityMarking: 'GXP-CONFIDENTIAL//ALCOA-PLUS',
      title: 'BioCore LIMS v4.2.1 Signed IQ/OQ/PQ Objective Evidence Bundle',
      content: JSON.stringify({
        system: 'BioCore LIMS Cloud v4.2.1',
        iq: 'VAL-IQ-2026-001 PASS',
        oq: 'VAL-OQ-2026-001 PASS',
        pq: 'VAL-PQ-2026-001 PASS',
        alcoaPlus: '100% Verified',
      }),
    },
    eng
  );

  // Demo FDA/EMA Inspector Portal Invite
  createPortalInvite(
    state,
    {
      id: 'ginv_fda_001',
      systemId: 'sys_lims_001',
      inspectorRole: 'FDA_EMA_INSPECTOR',
      inspectorOrg: 'FDA CDER Office of Manufacturing Quality',
      inspectorEmail: 'inspector.cder@fda.hhs.gov',
      pin: 'FDA-2026',
    },
    qa
  );

  // System 2: ClinTrial EDC Phase III — Basel Clinical Site (IN_VALIDATION / BLOCKED)
  createSystem(
    state,
    {
      id: 'sys_edc_002',
      name: 'ClinTrial EDC Phase III',
      version: '2.8.0-rc2',
      siteScope: 'BASEL_CLINICAL',
      intendedUse: 'ICH E6(R3) GCP multi-center Phase III oncology eCRF capture & query management',
      vendorName: 'Internal BioPharma Clinical Engineering',
      fdaFei: '3019940281',
      dunsNumber: '119402815',
      eudraSiteId: 'EU-CH-GCP9012',
      gxpDomain: 'GCP',
      gampCategory: 'CAT_5',
      directPatientSafetyImpact: true,
      directProductQualityImpact: true,
      electronicRecordsPart11: true,
      electronicSignaturesPart11: true,
      cloudSaasVendor: false,
      dailyClinicalBurnCents: 6500000,
      batchValueCents: 0,
    },
    eng
  );

  const edcControls = state.controls.filter((c) => c.systemId === 'sys_edc_002');
  edcControls.forEach((ctl, idx) => {
    if (idx < 21) {
      ctl.status = 'IMPLEMENTED';
      ctl.evidenceRef = `EDC-EVID-${ctl.code}`;
    } else {
      ctl.status = 'IN_PROGRESS';
    }
  });

  const iq2 = createProtocol(
    state,
    {
      id: 'prt_edc_iq_001',
      systemId: 'sys_edc_002',
      phase: 'IQ',
      protocolNumber: 'VAL-IQ-EDC-001',
      title: 'ClinTrial EDC Phase III EU-Central Sovereign Cluster IQ',
      testCases: [
        {
          tcId: 'IQ-EDC-001',
          ursId: 'URS-EDC-01',
          description: 'Verify EU sovereign Kubernetes cluster isolation & encrypted storage',
          expectedResult: 'AES-256 KMS active; zero cross-region replication',
          actualResult: 'Verified Frankfurt/Basel KMS encryption',
          stepStatus: 'PASS',
        },
      ],
    },
    eng
  );
  approveProtocol(state, iq2.id, { esigPin: '222222', signatureMeaning: 'QA_APPROVED' }, qa);

  const oq2 = createProtocol(
    state,
    {
      id: 'prt_edc_oq_001',
      systemId: 'sys_edc_002',
      phase: 'OQ',
      protocolNumber: 'VAL-OQ-EDC-001',
      title: 'ClinTrial EDC Investigator Signature & Edit-Check OQ',
      testCases: [
        {
          tcId: 'OQ-EDC-001',
          ursId: 'URS-EDC-02',
          description: 'Verify PI electronic signature invalidation upon post-sign eCRF value edit',
          expectedResult: 'Modifying signed eCRF field forces re-signature and logs audit reason',
          actualResult: 'FAIL: Minor lab unit dropdown change did not invalidate prior PI e-signature',
          stepStatus: 'FAIL',
        },
      ],
    },
    eng
  );

  createCapa(
    state,
    {
      id: 'cpa_edc_001',
      systemId: 'sys_edc_002',
      protocolId: oq2.id,
      severity: 'MAJOR',
      title: 'Lab unit dropdown edit failed to invalidate Investigator 21 CFR §11.70 e-signature link',
      description: 'Observed in OQ-EDC-001; blocks GCP production release until patched and re-tested.',
      rootCauseMethod: '5_WHYS',
      rootCauseSummary: 'Unit enum field omitted from dirty-hash signature trigger list.',
      correctiveAction: 'Include canonical unit field in eCRF record hash and signature invalidation hook.',
      preventiveAction: 'Generate signature trigger list automatically from canonical eCRF schema.',
      effectivenessVerified: false,
      clinicalDelayDays: 5,
    },
    eng
  );
  updateCapa(state, 'cpa_edc_001', { status: 'INVESTIGATING' }, eng);

  appendAudit(state, 'FACTORY_SEED_INITIALIZED', users[0], {
    systems: state.systems.length,
    controls: state.controls.length,
    protocols: state.protocols.length,
  });

  return state;
}

module.exports = { createInitialState };
