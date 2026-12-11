'use strict';

const { ensureSigningKeys, issueCertificate, appendAudit } = require('./security');
const { ensureVault, storeVaultDocument } = require('./vault-engine');
const { makeIban, makeLei, evaluateFeeParity, evaluateVopMatch, evaluateInstantTransfer, evaluateDailySanctionsSweep, evaluateAppFraudClaim } = require('./psr-engine');

function createSeededState() {
  const state = {
    apiKeys: [
      { id: 'usr_admin', name: 'Global IPR/PSR Admin', role: 'ADMIN', memberStateScope: 'ALL', key: 'psr_adm_demo_001' },
      { id: 'usr_hop', name: 'Head of Payments & SEPA Ops', role: 'HEAD_OF_PAYMENTS', memberStateScope: 'ALL', key: 'psr_hop_demo_001' },
      { id: 'usr_officer', name: 'EU PSR Compliance Officer', role: 'PSR_COMPLIANCE_OFFICER', memberStateScope: 'ALL', key: 'psr_off_demo_001' },
      { id: 'usr_fraud', name: 'APP Fraud Ops Lead', role: 'FRAUD_OPS_LEAD', memberStateScope: 'ALL', key: 'psr_frd_demo_001' },
      { id: 'usr_de_liaison', name: 'DE Bundesbank / BaFin Liaison', role: 'DE_BUNDESBANK_LIAISON', memberStateScope: 'DE', key: 'psr_de_demo_001' },
      { id: 'usr_auditor', name: 'Independent EBA Auditor', role: 'AUDITOR', memberStateScope: 'ALL', key: 'psr_aud_demo_001' },
    ],
    governance: {
      supervisoryFreeze: false,
      freezeReason: null,
      updatedAt: new Date().toISOString(),
      updatedBy: 'system',
    },
    psps: [],
    vopChecks: [],
    transfers: [],
    sanctionsSweeps: [],
    fraudClaims: [],
    waivers: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    radar: null,
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensureVault(state);
  const sysActor = { id: 'system', role: 'SYSTEM', memberStateScope: 'ALL' };

  // Seed PSP 1: RheinPay Bank AG (DE, Credit Institution — FULLY PASSING)
  const deSchedules = [
    { channel: 'ONLINE_BANKING', sctStandardFeeEurCents: '0', sctInstFeeEurCents: '0', monthlyTxCount: '140000' },
    { channel: 'MOBILE_APP', sctStandardFeeEurCents: '0', sctInstFeeEurCents: '0', monthlyTxCount: '295000' },
    { channel: 'API_CORPORATE', sctStandardFeeEurCents: '20', sctInstFeeEurCents: '20', monthlyTxCount: '48000' },
  ];
  const deFeeEval = evaluateFeeParity({ channelSchedules: deSchedules, vopFeeEurCents: '0', payerConfigurableLimitsEnabled: true });
  const pspDe = {
    id: 'psp_rheinpay_de',
    legalName: 'RheinPay Bank AG',
    lei: makeLei('549300RHEINPAYDE01'),
    bic: 'RHPBDEFFXXX',
    memberState: 'DE',
    ncaAuthority: 'BaFin / Deutsche Bundesbank',
    pspType: 'CREDIT_INSTITUTION',
    eurozone: true,
    reachability24x7Verified: true,
    epcVopSchemeMember: true,
    channelSchedules: deSchedules,
    vopFeeEurCents: '0',
    payerConfigurableLimitsEnabled: true,
    feeEvaluation: deFeeEval,
    status: 'CERTIFIED',
    createdAt: new Date().toISOString(),
    createdBy: 'usr_officer',
    certifiedAt: new Date().toISOString(),
    certifiedBy: 'usr_hop',
    certificate: null,
  };
  pspDe.certificate = issueCertificate(state, 'PSPS1', {
    pspId: pspDe.id,
    legalName: pspDe.legalName,
    lei: pspDe.lei,
    bic: pspDe.bic,
    memberState: 'DE',
    pspType: pspDe.pspType,
    feeParityCompliant: true,
    vopFreeOfCharge: true,
    certifiedBy: 'usr_hop',
  }).certificate;
  state.psps.push(pspDe);

  // Seed PSP 2: SeinePay EMI SAS (FR, E-Money Institution — PENDING / HAS OPEN FRAUD REFUND)
  const frSchedules = [
    { channel: 'ONLINE_BANKING', sctStandardFeeEurCents: '0', sctInstFeeEurCents: '0', monthlyTxCount: '62000' },
    { channel: 'API_CORPORATE', sctStandardFeeEurCents: '15', sctInstFeeEurCents: '15', monthlyTxCount: '18000' },
  ];
  const frFeeEval = evaluateFeeParity({ channelSchedules: frSchedules, vopFeeEurCents: '0', payerConfigurableLimitsEnabled: true });
  const pspFr = {
    id: 'psp_seinepay_fr',
    legalName: 'SeinePay EMI SAS',
    lei: makeLei('549300SEINEPAYFR02'),
    bic: 'SEINFRP1XXX',
    memberState: 'FR',
    ncaAuthority: 'ACPR / Banque de France',
    pspType: 'E_MONEY_INSTITUTION',
    eurozone: true,
    reachability24x7Verified: true,
    epcVopSchemeMember: true,
    channelSchedules: frSchedules,
    vopFeeEurCents: '0',
    payerConfigurableLimitsEnabled: true,
    feeEvaluation: frFeeEval,
    status: 'CERTIFIED',
    createdAt: new Date().toISOString(),
    createdBy: 'usr_officer',
    certifiedAt: new Date().toISOString(),
    certifiedBy: 'usr_hop',
    certificate: null,
  };
  pspFr.certificate = issueCertificate(state, 'PSPS1', {
    pspId: pspFr.id,
    legalName: pspFr.legalName,
    lei: pspFr.lei,
    bic: pspFr.bic,
    memberState: 'FR',
    pspType: pspFr.pspType,
    feeParityCompliant: true,
    vopFreeOfCharge: true,
    certifiedBy: 'usr_hop',
  }).certificate;
  state.psps.push(pspFr);

  // Seed VoP check for DE (MATCH)
  const dePayerIban = makeIban('DE', '370400440532013000');
  const dePayeeIban = makeIban('DE', '500105175407324931');
  const vopDeEval = evaluateVopMatch({
    iban: dePayeeIban,
    suppliedName: 'Müller Industrietechnik GmbH',
    registeredName: 'Mueller Industrietechnik GmbH',
    payerType: 'CORPORATE',
    responseTimeMs: 112,
    vopFeeEurCents: '0',
  });
  const vopDe = {
    id: 'vop_seed_de_001',
    pspId: pspDe.id,
    memberState: 'DE',
    payerType: 'CORPORATE',
    iban: vopDeEval.iban,
    suppliedName: 'Müller Industrietechnik GmbH',
    registeredNameMasked: '[REDACTED_GDPR]',
    disclosedPayeeName: vopDeEval.disclosedPayeeName,
    outcome: vopDeEval.outcome,
    matchBasis: vopDeEval.matchBasis,
    similarityBps: vopDeEval.similarityBps,
    slaCompliant: vopDeEval.slaCompliant,
    responseTimeMs: vopDeEval.responseTimeMs,
    vopFeeEurCents: vopDeEval.vopFeeEurCents,
    liabilityShiftNotice: vopDeEval.liabilityShiftNotice,
    violations: vopDeEval.violations,
    createdAt: new Date().toISOString(),
    createdBy: 'usr_officer',
    certificate: null,
  };
  vopDe.certificate = issueCertificate(state, 'PSVP1', {
    vopId: vopDe.id,
    pspId: pspDe.id,
    iban: vopDe.iban,
    outcome: vopDe.outcome,
    similarityBps: vopDe.similarityBps,
    slaCompliant: vopDe.slaCompliant,
    vopFeeEurCents: vopDe.vopFeeEurCents,
  }).certificate;
  state.vopChecks.push(vopDe);

  // Seed compliant 10s SCT Inst transfer for DE
  const txDeEval = evaluateInstantTransfer({
    payerIban: dePayerIban,
    payeeIban: dePayeeIban,
    amountEurCents: '450000',
    feeChargedEurCents: '0',
    standardSctFeeEurCents: '0',
    payerMaxLimitEurCents: '10000000',
    elapsedMs: 1420,
    vopOutcome: vopDe.outcome,
    payerOverrideConfirmed: true,
    perTxSanctionsPerformed: false,
  });
  const txDe = {
    id: 'sct_seed_de_001',
    pspId: pspDe.id,
    memberState: 'DE',
    endToEndId: 'E2E-RHEINPAY-2026-0001',
    payerIban: dePayerIban,
    payeeIban: dePayeeIban,
    vopCheckId: vopDe.id,
    channel: 'ONLINE_BANKING',
    ...txDeEval,
    createdAt: new Date().toISOString(),
    createdBy: 'usr_officer',
    certificate: null,
  };
  txDe.certificate = issueCertificate(state, 'PSIN1', {
    transferId: txDe.id,
    pspId: pspDe.id,
    endToEndId: txDe.endToEndId,
    amountEurCents: txDe.amountEurCents,
    elapsedMs: txDe.elapsedMs,
    sla10sCompliant: txDe.sla10sCompliant,
    feeParityCompliant: txDe.feeParityCompliant,
    status: txDe.status,
  }).certificate;
  state.transfers.push(txDe);

  // Seed Certified Art. 5d Daily Sanctions Sweep for DE
  const sweepDeEval = evaluateDailySanctionsSweep({
    customers: [
      { id: 'CUST-DE-001', name: 'Mueller Industrietechnik GmbH' },
      { id: 'CUST-DE-002', name: 'Anna Schmidt' },
    ],
    sanctionsList: [{ id: 'EU-269-999', name: 'Designated Shell Holding Ltd', regulationRef: 'Council Reg (EU) 269/2014' }],
    hoursSincePreviousSweep: 22,
    txScreeningDisabledVerified: true,
    triggeredByListUpdate: false,
  });
  const sweepDe = {
    id: 'swp_seed_de_001',
    pspId: pspDe.id,
    memberState: 'DE',
    euSanctionsListVersion: 'EU-CFSP-2026-12-07',
    ...sweepDeEval,
    status: 'CERTIFIED',
    executedAt: new Date().toISOString(),
    createdBy: 'usr_officer',
    certifiedAt: new Date().toISOString(),
    certifiedBy: 'usr_hop',
    certificate: null,
  };
  sweepDe.certificate = issueCertificate(state, 'PSSW1', {
    sweepId: sweepDe.id,
    pspId: pspDe.id,
    euSanctionsListVersion: sweepDe.euSanctionsListVersion,
    totalCustomersScreened: sweepDe.totalCustomersScreened,
    hitsDetected: sweepDe.hitsDetected,
    txScreeningDisabledVerified: true,
    certifiedBy: 'usr_hop',
  }).certificate;
  state.sanctionsSweeps.push(sweepDe);

  // Seed Pending APP Fraud Impersonation Claim for FR (makes FR gate BLOCKED until settled)
  const frClaimEval = evaluateAppFraudClaim({
    amountEurCents: '185000',
    fraudScenario: 'BANK_IMPERSONATION',
    payerType: 'CONSUMER',
    vopPerformed: true,
    vopMisreported: false,
    vopOutcome: 'MATCH',
    grossNegligenceProven: false,
    policeReportFiled: true,
    ecpNotified: true,
  });
  state.fraudClaims.push({
    id: 'frd_seed_fr_001',
    pspId: pspFr.id,
    memberState: 'FR',
    transferId: null,
    claimantRef: 'PSU-FR-8821',
    spoofedChannel: 'SPOOFED_BANK_CALLER_ID',
    ...frClaimEval,
    status: 'PENDING_DECISION',
    certificate: null,
    createdAt: new Date().toISOString(),
    createdBy: 'usr_fraud',
    decidedAt: null,
    decidedBy: null,
  });

  // Seed encrypted vault document for DE
  storeVaultDocument(
    state,
    {
      pspId: pspDe.id,
      memberState: 'DE',
      docType: 'EPC_VOP_SCHEME_ATTESTATION',
      title: 'RheinPay Bank AG — EPC VoP Directory Adherence Certificate 2026',
      content: JSON.stringify({
        bic: pspDe.bic,
        lei: pspDe.lei,
        epcVopSchemeVersion: '1.0',
        maxLatencyMs: 5000,
        zeroFeeVerified: true,
      }),
    },
    sysActor
  );

  appendAudit(state, 'FACTORY_SEED_INITIALIZED', sysActor, {
    psps: state.psps.length,
    vopChecks: state.vopChecks.length,
    transfers: state.transfers.length,
    sanctionsSweeps: state.sanctionsSweeps.length,
    fraudClaims: state.fraudClaims.length,
  });

  return state;
}

module.exports = {
  createSeededState,
  makeIban,
  makeLei,
};
