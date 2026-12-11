'use strict';

const { ensureSigningKeys, ensurePortalSecret, appendAudit } = require('./security');
const { ensureVaultState } = require('./vault-engine');
const { addInvestigator } = require('./recusal-engine');
const {
  submitAnonymousReport,
  acknowledgeCase,
  postReporterMessage,
  postInvestigatorMessage,
  proposeClosure,
  approveClosure,
} = require('./case-engine');
const { ensureCheckinsForCase } = require('./retaliation-engine');
const { createBoardPortalLink, issuePostureCertificate } = require('./governance-engine');

function createSeedState() {
  const state = {
    version: '1.0.0',
    workspace: {
      name: 'NordicCloud GmbH & Inc. — Global Speak-Up Hotline',
      defaultJurisdiction: 'EU_2019_1937',
      employeeCount: 240,
      zeroIpPolicy: true,
      allowAnonymousReporting: true,
      externalOmbudsEmail: 'ombuds@independent-counsel.example',
      dataResidency: 'EU-Central (Self-Hosted)',
    },
    apiKeys: {
      wf_adm_demo_2026: {
        id: 'usr_admin_cco',
        name: 'Elena Lindqvist (Chief Compliance Officer)',
        role: 'admin',
        investigatorId: 'inv_cco',
      },
      wf_inv_ombuds_2026: {
        id: 'usr_ombuds',
        name: 'Dr. Marcus Weber (External Ombudsperson)',
        role: 'investigator',
        investigatorId: 'inv_ombuds',
      },
      wf_inv_board_2026: {
        id: 'usr_board_chair',
        name: 'Claire Vance (Board Audit Committee Chair)',
        role: 'admin',
        investigatorId: 'inv_board',
      },
      wf_inv_cfo_2026: {
        id: 'usr_cfo',
        name: 'Victor Sterling (VP of Finance)',
        role: 'investigator',
        investigatorId: 'inv_cfo',
      },
      wf_aud_demo_2026: {
        id: 'usr_auditor',
        name: 'External Statutory Auditor',
        role: 'auditor',
        investigatorId: null,
      },
    },
    signingKeys: [],
    portalHmacSecret: null,
    revokedJtis: {},
    vault: null,
    investigators: [],
    cases: [],
    caseSeq: 0,
    retaliationCheckins: [],
    retaliationIncidents: [],
    waivers: [],
    portalLinks: [],
    certificates: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
    lastRadarSweep: null,
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);
  ensureVaultState(state);

  const sysActor = { id: 'usr_admin_cco', name: 'Elena Lindqvist (Chief Compliance Officer)', role: 'admin' };
  const boardActor = { id: 'usr_board_chair', name: 'Claire Vance (Board Audit Committee Chair)', role: 'admin', investigatorId: 'inv_board' };
  const ombudsActor = { id: 'usr_ombuds', name: 'Dr. Marcus Weber (External Ombudsperson)', role: 'investigator', investigatorId: 'inv_ombuds' };

  addInvestigator(
    state,
    {
      id: 'inv_cco',
      name: 'Elena Lindqvist',
      email: 'elena.lindqvist@nordiccloud.example',
      title: 'Chief Compliance Officer',
      department: 'Legal & Compliance',
      apiActorId: 'usr_admin_cco',
      aliases: ['CCO'],
    },
    sysActor
  );
  addInvestigator(
    state,
    {
      id: 'inv_ombuds',
      name: 'Dr. Marcus Weber',
      email: 'm.weber@independent-counsel.example',
      title: 'External Ombudsperson',
      department: 'External Legal Counsel',
      isIndependentExternal: true,
      apiActorId: 'usr_ombuds',
      aliases: ['Ombuds'],
    },
    sysActor
  );
  addInvestigator(
    state,
    {
      id: 'inv_board',
      name: 'Claire Vance',
      email: 'c.vance@board-audit.example',
      title: 'Board Audit Committee Chair',
      department: 'Board of Directors',
      isBoardAuditMember: true,
      apiActorId: 'usr_board_chair',
      aliases: ['Audit Committee Chair'],
    },
    sysActor
  );
  addInvestigator(
    state,
    {
      id: 'inv_cfo',
      name: 'Victor Sterling',
      email: 'v.sterling@nordiccloud.example',
      title: 'VP of Finance',
      department: 'Finance',
      apiActorId: 'usr_cfo',
      aliases: ['CFO', 'VP Finance'],
    },
    sysActor
  );

  // Case 1: SOX §301 Financial Fraud implicating VP of Finance -> triggers automatic Ethical Wall Recusal & Board Escalation
  const twoDaysAgo = new Date(Date.now() - 2 * 86400 * 1000).toISOString();
  const c1 = submitAnonymousReport(
    state,
    {
      title: 'Q4 Channel-Stuffing & Side-Letter Revenue Recognition Override',
      narrative:
        'During Q4 close, side letters granting unconditional 90-day return rights were withheld from external auditors to recognize $1.4M ARR prematurely. Author: stripped-check',
      evidenceNotes: 'Enterprise order #INV-2026-8841 and unsigned amendment PDF held in Finance shared drive.',
      category: 'financial_fraud_sox',
      jurisdiction: 'US_SOX_301',
      implicatedPersons: ['Victor Sterling', 'VP of Finance'],
      implicatedDepartments: ['Finance'],
    },
    { id: 'cas_demo_sox', submittedAt: twoDaysAgo, accessKey: 'WF-DEMO-SOX1-2026-SAFE' }
  );
  const case1Obj = state.cases.find((c) => c.id === c1.caseId);
  ensureCheckinsForCase(state, case1Obj);
  acknowledgeCase(
    state,
    c1.caseId,
    { note: 'Received by Board Audit Committee Chair under SOX §301. Ethical Wall enforced automatically against implicated Finance personnel.' },
    boardActor
  );
  postReporterMessage(state, {
    caseCode: c1.caseCode,
    accessKey: 'WF-DEMO-SOX1-2026-SAFE',
    body: 'Thank you for enforcing the ethical wall. Two additional side-letter invoice IDs are INV-2026-8890 and INV-2026-8904.',
  });

  // Case 2: EU Directive 2019/1937 Data Protection report (pending acknowledgement within 7-day statutory window)
  const oneDayAgo = new Date(Date.now() - 1 * 86400 * 1000).toISOString();
  const c2 = submitAnonymousReport(
    state,
    {
      title: 'Unencrypted EU Customer Telemetry Export to Unapproved Subprocessor',
      narrative:
        'Analytics pipeline scripts were modified to mirror raw EU customer email and behavioral logs to an unapproved third-party bucket outside the EEA without a DPA or TIA.',
      category: 'data_privacy_gdpr',
      jurisdiction: 'EU_2019_1937',
      implicatedDepartments: ['Data Platform'],
    },
    { id: 'cas_demo_eu', submittedAt: oneDayAgo, accessKey: 'WF-DEMO-EU02-2026-SAFE' }
  );
  const case2Obj = state.cases.find((c) => c.id === c2.caseId);
  ensureCheckinsForCase(state, case2Obj);

  // Case 3: Closed & Substantiated HinSchG Procurement Kickback case with Dual-Control Closure Certificate
  const twelveDaysAgo = new Date(Date.now() - 12 * 86400 * 1000).toISOString();
  const c3 = submitAnonymousReport(
    state,
    {
      title: 'Undisclosed Vendor Ownership Conflict in Cloud Reseller Tender',
      narrative:
        'A regional procurement lead steered a EUR 180,000 hardware contract to a reseller partially owned by a relative without declaring the conflict of interest.',
      category: 'bribery_corruption',
      jurisdiction: 'DE_HINSCHG',
      implicatedDepartments: ['Procurement'],
    },
    { id: 'cas_demo_closed', submittedAt: twelveDaysAgo, accessKey: 'WF-DEMO-DE03-2026-SAFE' }
  );
  const case3Obj = state.cases.find((c) => c.id === c3.caseId);
  ensureCheckinsForCase(state, case3Obj);
  postInvestigatorMessage(
    state,
    c3.caseId,
    { body: 'External Ombudsperson opened an independent vendor registry review and verified corporate beneficial ownership records.' },
    ombudsActor
  );
  proposeClosure(
    state,
    c3.caseId,
    {
      outcome: 'substantiated',
      remediationSummary: 'Vendor contract terminated under conflict clause, dual-signoff tender threshold lowered to EUR 25,000, and mandatory annual COI attestation enacted.',
    },
    ombudsActor
  );
  approveClosure(state, c3.caseId, boardActor);

  createBoardPortalLink(
    state,
    { label: 'Q4 Board Audit Committee Briefing', pin: '202607', ttlHours: 720 },
    boardActor
  );

  issuePostureCertificate(state, sysActor);

  appendAudit(state, {
    actor: 'system',
    action: 'WORKSPACE_SEEDED',
    resourceType: 'workspace',
    resourceId: 'whistleforge',
    details: { cases: state.cases.length, investigators: state.investigators.length },
  });

  return state;
}

module.exports = { createSeedState };
