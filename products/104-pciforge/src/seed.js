'use strict';

const { ensureSigningKeys, appendAudit, hashPin, issueCertificate } = require('./security');
const { ensureVault, storeVaultDocument } = require('./vault-engine');
const {
  PCI_V401_CONTROLS,
  classifyPciScope,
  evaluatePaymentPageIntegrity,
  evaluateAsvScan,
  scoreTargetedRiskAnalysis,
  evaluateTpspCompliance,
  compileAocDossier,
} = require('./pci-engine');

const DEMO_API_KEYS = {
  pci_adm_demo_001: { id: 'usr_admin_01', name: 'PCI Program Admin', role: 'ADMIN', cdeScope: 'ALL' },
  pci_qsa_demo_002: { id: 'usr_qsa_02', name: 'Lead ISA / QSA Liaison', role: 'ISA_QSA_LEAD', cdeScope: 'ALL' },
  pci_sec_demo_003: { id: 'usr_sec_03', name: 'Payment Security Officer', role: 'PAYMENT_SECURITY_OFFICER', cdeScope: 'ALL' },
  pci_eng_demo_004: { id: 'usr_eng_04', name: 'Checkout Platform Engineer', role: 'CHECKOUT_ENGINEER', cdeScope: 'ALL' },
  pci_unit_demo_005: { id: 'usr_unit_05', name: 'Retail Unit Liaison', role: 'MERCHANT_UNIT_LIAISON', cdeScope: 'RETAIL_CHECKOUT' },
  pci_aud_demo_006: { id: 'usr_aud_06', name: 'Read-Only PCI Auditor', role: 'AUDITOR', cdeScope: 'ALL' },
};

function createInitialState() {
  const nowIso = new Date().toISOString();
  const oneYearFromNow = new Date(Date.now() + 365 * 86400000).toISOString();
  const tenDaysAgo = new Date(Date.now() - 10 * 86400000).toISOString();
  const expiredDate = new Date(Date.now() - 15 * 86400000).toISOString();
  const systemActor = { id: 'usr_eng_04', role: 'CHECKOUT_ENGINEER', cdeScope: 'ALL' };
  const qsaActor = { id: 'usr_qsa_02', role: 'ISA_QSA_LEAD', cdeScope: 'ALL' };

  const state = {
    meta: {
      product: 'PCIForge',
      version: '1.0.0',
      standard: 'PCI-DSS v4.0.1 (March 31, 2025 Mandates)',
      createdAt: nowIso,
    },
    apiKeys: { ...DEMO_API_KEYS },
    security: {},
    governance: {
      acquirerFreeze: { active: false, reason: null, updatedAt: null, updatedBy: null },
      lastRadarRunAt: null,
    },
    cdes: [],
    controls: [],
    paymentPages: [],
    scans: [],
    tras: [],
    tpsps: [],
    waivers: [],
    portalInvites: [],
    portalRfis: [],
    webhooks: [],
    webhookDeliveries: [],
    radarHistory: [],
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensureVault(state);

  // CDE #1: Fully Compliant Service Provider Level 1 (ROC + AOC) -> PASSES PCI Gate immediately
  const cls1 = classifyPciScope({
    entityRole: 'SERVICE_PROVIDER',
    annualTransactions: 14500000,
    channel: 'ECOMMERCE',
    storesChd: true,
    processesChd: true,
    transmitsChd: true,
  });
  const cde1 = {
    id: 'cde_paycore_001',
    name: 'PayCore Tokenization & Checkout Vault CDE',
    cdeScope: 'PAYMENTS_CORE',
    mid: 'MID482910482910',
    acquirerBin: '45329100',
    acquirerName: 'First Global Merchant Acquiring Bank',
    qsaCompanyName: 'Aegis PCI QSA Associates LLC',
    entityRole: cls1.entityRole,
    annualTransactions: 14500000,
    channel: 'ECOMMERCE',
    classification: cls1,
    aocStatus: 'CERTIFIED_ACTIVE',
    aocCertifiedAt: nowIso,
    aocExpiresAt: oneYearFromNow,
    aocCertifiedBy: qsaActor.id,
    aocCertificate: null,
    lastScopeReviewAt: nowIso,
    createdAt: nowIso,
    createdBy: systemActor.id,
  };
  state.cdes.push(cde1);

  for (const tpl of PCI_V401_CONTROLS) {
    state.controls.push({
      id: `ctl_pc1_${tpl.reqId.replace(/\./g, '_')}`,
      cdeId: cde1.id,
      cdeScope: cde1.cdeScope,
      reqId: tpl.reqId,
      principalReq: tpl.principalReq,
      title: tpl.title,
      march2025Mandate: tpl.march2025Mandate,
      nonWaivable: tpl.nonWaivable,
      customizedEligible: tpl.customizedEligible,
      approach: 'DEFINED',
      status: 'IN_PLACE',
      evidenceRef: `QSA-EV-${tpl.reqId}`,
      traId: null,
      updatedAt: nowIso,
      updatedBy: systemActor.id,
    });
  }

  // Clean monitored payment page for CDE #1 (Req. 6.4.3 & 11.6.1)
  const page1 = {
    id: 'pg_paycore_001',
    cdeId: cde1.id,
    cdeScope: cde1.cdeScope,
    pageName: 'PayCore Hosted Card Fields Checkout',
    pageUrl: 'https://checkout.paycore.example/v4/card-fields',
    checkCadenceDays: 7,
    authorizedScripts: [
      {
        scriptUrl: 'https://checkout.paycore.example/assets/tokenizer.v4.min.js',
        sha384Integrity: 'sha384-9k8LmN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hI7jK6lM5nO4pQ3rS2tU1vW0xY9zA8',
        businessJustification: 'First-party client-side PAN tokenization before cardholder submission to HSM vault',
        cspDirective: "script-src 'self'",
        authorizedBy: systemActor.id,
        authorizedAt: nowIso,
      },
      {
        scriptUrl: 'https://checkout.paycore.example/assets/3ds2-challenge.min.js',
        sha384Integrity: 'sha384-1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R9s0T1u2V3w4X5y6Z7a8B9c0D1e2F',
        businessJustification: 'EMV 3-D Secure v2.2 cardholder step-up authentication challenge frame loader',
        cspDirective: "script-src 'self'",
        authorizedBy: systemActor.id,
        authorizedAt: nowIso,
      },
    ],
    expectedHeaders: {
      'Content-Security-Policy': "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
      'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
      'X-Frame-Options': 'DENY',
    },
    lastCheckedAt: nowIso,
    lastEvaluation: null,
    status: 'ATTESTED_CLEAN',
    attestedAt: nowIso,
    attestedBy: qsaActor.id,
    certificate: null,
    createdAt: nowIso,
    createdBy: systemActor.id,
  };
  page1.lastEvaluation = evaluatePaymentPageIntegrity(page1, {
    scripts: page1.authorizedScripts.map((s) => ({ scriptUrl: s.scriptUrl, sha384Integrity: s.sha384Integrity })),
    headers: page1.expectedHeaders,
    checkedAt: nowIso,
  });
  page1.certificate = issueCertificate(state, 'PCIS1', {
    pageId: page1.id,
    cdeId: cde1.id,
    pageUrl: page1.pageUrl,
    authorizedScriptCount: 2,
    attestedBy: qsaActor.id,
  }).certificate;
  state.paymentPages.push(page1);

  // Passing Quarterly ASV scan for CDE #1
  const scan1Eval = evaluateAsvScan({
    scanType: 'QUARTERLY_ASV_EXTERNAL',
    findings: [
      { cveId: 'CVE-2025-10042', host: 'checkout.paycore.example', cvssScore: 2.6, title: 'Low-severity TLS cipher preference order note' },
    ],
    scanDate: tenDaysAgo,
  });
  const scan1 = {
    id: 'scn_paycore_q4',
    cdeId: cde1.id,
    cdeScope: cde1.cdeScope,
    scanType: 'QUARTERLY_ASV_EXTERNAL',
    quarter: '2026-Q4',
    vendorName: 'Qualys PCI SSC Approved Scanning Vendor',
    asvCertificateId: 'ASV-Q4-2026-88412',
    targetHosts: ['checkout.paycore.example', 'api-token.paycore.example'],
    findings: [
      { cveId: 'CVE-2025-10042', host: 'checkout.paycore.example', cvssScore: 2.6, title: 'Low-severity TLS cipher preference order note' },
    ],
    scanDate: tenDaysAgo,
    evaluation: scan1Eval,
    status: 'ATTESTED_PASS',
    attestedAt: nowIso,
    attestedBy: qsaActor.id,
    certificate: null,
    createdAt: tenDaysAgo,
    createdBy: systemActor.id,
  };
  scan1.certificate = issueCertificate(state, 'PCAV1', {
    scanId: scan1.id,
    cdeId: cde1.id,
    quarter: scan1.quarter,
    maxCvss: scan1Eval.maxCvss,
    attestedBy: qsaActor.id,
  }).certificate;
  state.scans.push(scan1);

  // Approved Req. 12.3.1 TRA for CDE #1
  const tra1Score = scoreTargetedRiskAnalysis({
    likelihood: 2,
    impact: 3,
    cdeExposureFactor: 1,
    proposedCadenceDays: 7,
    monthsExposed: 1,
    exposedCardCount: 0,
  });
  const tra1 = {
    id: 'tra_paycore_001',
    cdeId: cde1.id,
    cdeScope: cde1.cdeScope,
    title: 'Req. 11.6.1 Payment-Page Header & Script Tamper Check Cadence TRA',
    targetRequirement: '11.6.1',
    traType: 'PERIODIC_FREQUENCY_12_3_1',
    justification: 'Automated hourly SRI/CSP checks exceed the 7-day statutory ceiling',
    scoring: tra1Score,
    status: 'APPROVED',
    remediationStatus: 'MONITORED',
    approvedAt: nowIso,
    approvedBy: qsaActor.id,
    remediationClosedAt: null,
    remediationClosedBy: null,
    certificate: null,
    remediationCertificate: null,
    nextReviewAt: oneYearFromNow,
    createdAt: nowIso,
    createdBy: systemActor.id,
  };
  tra1.certificate = issueCertificate(state, 'PCTR1', {
    traId: tra1.id,
    cdeId: cde1.id,
    targetRequirement: tra1.targetRequirement,
    tier: tra1Score.tier,
    approvedBy: qsaActor.id,
  }).certificate;
  state.tras.push(tra1);

  // Compliant TPSP for CDE #1
  const tpsp1 = {
    id: 'tpsp_hsm_001',
    cdeId: cde1.id,
    cdeScope: cde1.cdeScope,
    vendorName: 'VaultCloud HSM & Card Network Acquirer Gateway',
    serviceCategory: 'CLOUD_HSM_PROCESSOR',
    pciLevel: 'SERVICE_PROVIDER_LEVEL_1',
    aocExpiresAt: oneYearFromNow,
    writtenChdAcknowledgement: true,
    responsibilityMatrixDocumented: true,
    sharedResponsibilities: ['Req. 3.6 Key Management HSM (TPSP)', 'Req. 6.4.3 Checkout Script Inventory (Merchant)'],
    compliance: null,
    status: 'ATTESTED_COMPLIANT',
    attestedAt: nowIso,
    attestedBy: qsaActor.id,
    certificate: null,
    createdAt: nowIso,
    createdBy: systemActor.id,
  };
  tpsp1.compliance = evaluateTpspCompliance(tpsp1);
  tpsp1.certificate = issueCertificate(state, 'PCTP1', {
    tpspId: tpsp1.id,
    cdeId: cde1.id,
    vendorName: tpsp1.vendorName,
    attestedBy: qsaActor.id,
  }).certificate;
  state.tpsps.push(tpsp1);

  // Issue initial AOC Certificate for CDE #1
  const dossier1 = compileAocDossier(
    cde1,
    state.controls.filter((c) => c.cdeId === cde1.id),
    [page1],
    [scan1],
    [tra1],
    [tpsp1],
    []
  );
  cde1.aocCertificate = issueCertificate(state, 'PCAO1', {
    cdeId: cde1.id,
    cdeName: cde1.name,
    mid: cde1.mid,
    level: cde1.classification.level,
    validationInstrument: cde1.classification.validationInstrument,
    readinessPct: dossier1.readiness.readinessPct,
    march2025Pct: dossier1.readiness.march2025Pct,
    dossierDigest: dossier1.canonicalDigest,
    expiresAt: oneYearFromNow,
    certifiedBy: qsaActor.id,
  }).certificate;

  // CDE #2: Merchant Level 2 (SAQ A-EP) with active remediation items in RETAIL_CHECKOUT scope
  const cls2 = classifyPciScope({
    entityRole: 'MERCHANT',
    annualTransactions: 2400000,
    channel: 'ECOMMERCE',
    storesChd: false,
    processesChd: true,
    transmitsChd: true,
  });
  const cde2 = {
    id: 'cde_retail_002',
    name: 'RetailShop Direct-Post E-Commerce CDE',
    cdeScope: 'RETAIL_CHECKOUT',
    mid: 'MID904411220033',
    acquirerBin: '542188',
    acquirerName: 'Commerce Acquiring Partners',
    qsaCompanyName: 'Aegis PCI QSA Associates LLC',
    entityRole: cls2.entityRole,
    annualTransactions: 2400000,
    channel: 'ECOMMERCE',
    classification: cls2,
    aocStatus: 'REMEDIATION_REQUIRED',
    aocCertifiedAt: null,
    aocExpiresAt: null,
    aocCertifiedBy: null,
    aocCertificate: null,
    lastScopeReviewAt: nowIso,
    createdAt: nowIso,
    createdBy: systemActor.id,
  };
  state.cdes.push(cde2);

  for (const tpl of PCI_V401_CONTROLS) {
    const isGap = tpl.reqId === '6.4.3' || tpl.reqId === '8.4.2' || tpl.reqId === '11.6.1';
    state.controls.push({
      id: `ctl_rc2_${tpl.reqId.replace(/\./g, '_')}`,
      cdeId: cde2.id,
      cdeScope: cde2.cdeScope,
      reqId: tpl.reqId,
      principalReq: tpl.principalReq,
      title: tpl.title,
      march2025Mandate: tpl.march2025Mandate,
      nonWaivable: tpl.nonWaivable,
      customizedEligible: tpl.customizedEligible,
      approach: 'DEFINED',
      status: isGap ? 'NOT_MET' : 'IN_PLACE',
      evidenceRef: isGap ? null : `SAQ-EV-${tpl.reqId}`,
      traId: null,
      updatedAt: nowIso,
      updatedBy: systemActor.id,
    });
  }

  // Payment page for CDE #2 with unauthorized analytics script alert
  const page2 = {
    id: 'pg_retail_002',
    cdeId: cde2.id,
    cdeScope: cde2.cdeScope,
    pageName: 'RetailShop Express Checkout',
    pageUrl: 'https://shop.retail.example/checkout/payment',
    checkCadenceDays: 7,
    authorizedScripts: [
      {
        scriptUrl: 'https://shop.retail.example/static/pay-form.js',
        sha384Integrity: 'sha384-AaBbCcDdEeFfGgHhIiJjKkLlMmNnOoPpQqRrSsTtUuVvWwXxYyZz0123456789+/=',
        businessJustification: 'Core checkout direct-post form submission handler',
        cspDirective: "script-src 'self'",
        authorizedBy: systemActor.id,
        authorizedAt: nowIso,
      },
    ],
    expectedHeaders: {
      'Content-Security-Policy': "default-src 'self'; script-src 'self'",
      'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    },
    lastCheckedAt: nowIso,
    lastEvaluation: null,
    status: 'TAMPER_ALERT',
    attestedAt: null,
    attestedBy: null,
    certificate: null,
    createdAt: nowIso,
    createdBy: systemActor.id,
  };
  page2.lastEvaluation = evaluatePaymentPageIntegrity(page2, {
    scripts: [
      { scriptUrl: 'https://shop.retail.example/static/pay-form.js', sha384Integrity: page2.authorizedScripts[0].sha384Integrity },
      { scriptUrl: 'https://cdn-unapproved.sketchy.example/analytics-tag.js', sha384Integrity: 'sha384-rogue' },
    ],
    headers: page2.expectedHeaders,
    checkedAt: nowIso,
  });
  state.paymentPages.push(page2);

  // Failing ASV scan for CDE #2 (CVSS 7.5 >= 4.0)
  const scan2Eval = evaluateAsvScan({
    scanType: 'QUARTERLY_ASV_EXTERNAL',
    findings: [
      { cveId: 'CVE-2025-44109', host: 'shop.retail.example', cvssScore: 7.5, title: 'Outdated reverse proxy HTTP/2 DoS & header smuggling' },
    ],
    scanDate: tenDaysAgo,
  });
  state.scans.push({
    id: 'scn_retail_q4_fail',
    cdeId: cde2.id,
    cdeScope: cde2.cdeScope,
    scanType: 'QUARTERLY_ASV_EXTERNAL',
    quarter: '2026-Q4',
    vendorName: 'Qualys PCI SSC Approved Scanning Vendor',
    asvCertificateId: 'ASV-Q4-2026-FAIL-991',
    targetHosts: ['shop.retail.example'],
    findings: [
      { cveId: 'CVE-2025-44109', host: 'shop.retail.example', cvssScore: 7.5, title: 'Outdated reverse proxy HTTP/2 DoS & header smuggling' },
    ],
    scanDate: tenDaysAgo,
    evaluation: scan2Eval,
    status: scan2Eval.status,
    attestedAt: null,
    attestedBy: null,
    certificate: null,
    createdAt: tenDaysAgo,
    createdBy: systemActor.id,
  });

  // Expired TPSP AOC for CDE #2
  const tpsp2 = {
    id: 'tpsp_cdn_002',
    cdeId: cde2.id,
    cdeScope: cde2.cdeScope,
    vendorName: 'EdgeCDN WAF & Checkout Script Accelerator',
    serviceCategory: 'WAF_CDN_PROVIDER',
    pciLevel: 'SERVICE_PROVIDER_LEVEL_1',
    aocExpiresAt: expiredDate,
    writtenChdAcknowledgement: true,
    responsibilityMatrixDocumented: false,
    sharedResponsibilities: ['Req. 6.4.2 Automated WAF (TPSP)'],
    compliance: null,
    status: 'NON_COMPLIANT',
    attestedAt: null,
    attestedBy: null,
    certificate: null,
    createdAt: nowIso,
    createdBy: systemActor.id,
  };
  tpsp2.compliance = evaluateTpspCompliance(tpsp2);
  state.tpsps.push(tpsp2);

  // Seed 1 QSA evidence document in 7-year AES-256-GCM vault
  storeVaultDocument(
    state,
    {
      cdeId: cde1.id,
      cdeScope: cde1.cdeScope,
      docType: 'ROC_QSA_WORKPAPER',
      title: 'PayCore FY2026 PCI-DSS v4.0.1 Network Segmentation & HSM Architecture Evidence',
      content: JSON.stringify({
        cdeId: cde1.id,
        vlanSegmentationVerified: true,
        tlsVersion: 'TLS 1.3',
        maskedSamplePan: '453291******0366',
        note: 'Zero raw PAN or SAD stored in evidence bundle per Req. 3.3/3.4',
      }),
    },
    qsaActor
  );

  // Seed Demo External QSA Assessor Portal Invite (pinv_qsa_001 / PIN QSA-2026)
  state.portalInvites.push({
    id: 'pinv_qsa_001',
    cdeId: cde1.id,
    cdeScope: cde1.cdeScope,
    recipientOrg: 'Aegis PCI QSA Associates LLC',
    recipientRole: 'QSA_ASSESSOR',
    pinHash: hashPin('QSA-2026'),
    status: 'ACTIVE',
    createdAt: nowIso,
    createdBy: qsaActor.id,
  });

  appendAudit(state, 'PCIFORGE_FACTORY_SEEDED', { id: 'system', role: 'SYSTEM', cdeScope: 'ALL' }, {
    cdeCount: state.cdes.length,
    controlCount: state.controls.length,
  });

  return state;
}

module.exports = {
  DEMO_API_KEYS,
  createInitialState,
};
