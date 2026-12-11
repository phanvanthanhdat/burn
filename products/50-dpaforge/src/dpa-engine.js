'use strict';

const {
  randomId,
  sha256Hex,
  canonicalJson,
  normalizeSlug,
  isValidSlug,
  signEd25519Certificate
} = require('./security');

const EU_ADEQUATE_COUNTRIES = new Set([
  'AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR', 'DE', 'GR', 'HU', 'IE',
  'IT', 'LV', 'LT', 'LU', 'MT', 'NL', 'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE',
  'IS', 'LI', 'NO', 'AD', 'AR', 'CA', 'FO', 'GG', 'IL', 'IM', 'JP', 'JE', 'KR', 'NZ', 'CH', 'UK', 'GB', 'UY'
]);

const VALID_JURISDICTIONS = new Set(['EU', 'UK', 'CH', 'US', 'US-CA', 'VN', 'SG', 'APAC', 'GLOBAL']);
const VALID_CUSTOMER_ROLES = new Set(['controller', 'processor']);
const VALID_STATUSES = new Set(['draft', 'sent_to_customer', 'customer_signed', 'executed', 'superseded', 'terminated']);

function renderZeroEvalTemplate(templateBody, vars = {}) {
  return String(templateBody || '').replace(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g, (_, key) => {
    const val = vars[key];
    return val === undefined || val === null ? '' : String(val);
  });
}

function normalizeJurisdictions(raw) {
  const list = Array.isArray(raw)
    ? raw
    : typeof raw === 'string'
      ? raw.split(',')
      : ['EU'];
  const cleaned = [...new Set(
    list
      .map((j) => String(j || '').trim().toUpperCase())
      .filter((j) => VALID_JURISDICTIONS.has(j))
  )];
  return cleaned.length > 0 ? cleaned : ['EU'];
}

function determineTransferMechanisms({ jurisdictions, customerRole, processorJurisdiction = 'US-DE', activeSubprocessors = [] }) {
  const mechanisms = [];
  const jSet = new Set(jurisdictions);
  const role = customerRole === 'processor' ? 'processor' : 'controller';
  const sccModule = role === 'processor' ? 'EU_SCC_2021_MODULE_3_P2P' : 'EU_SCC_2021_MODULE_2_C2P';

  const processorCountry = String(processorJurisdiction || 'US').split('-')[0].toUpperCase();
  const processorIsThirdCountry = !EU_ADEQUATE_COUNTRIES.has(processorCountry);
  const thirdCountrySubprocessors = activeSubprocessors.filter(
    (s) => !EU_ADEQUATE_COUNTRIES.has(String(s.country || 'US').split('-')[0].toUpperCase())
  );
  const involvesCrossBorderThirdCountry = processorIsThirdCountry || thirdCountrySubprocessors.length > 0;

  if (jSet.has('EU') || jSet.has('GLOBAL')) {
    mechanisms.push('GDPR_ART_28_DPA');
    if (involvesCrossBorderThirdCountry) {
      mechanisms.push(sccModule);
    }
  }
  if (jSet.has('UK') || jSet.has('GLOBAL')) {
    mechanisms.push('UK_GDPR_ART_28');
    if (involvesCrossBorderThirdCountry) {
      mechanisms.push('UK_IDTA_ADDENDUM_2022');
    }
  }
  if (jSet.has('CH')) {
    mechanisms.push('SWISS_REVFADP_ADDENDUM');
  }
  if (jSet.has('US') || jSet.has('US-CA') || jSet.has('GLOBAL')) {
    mechanisms.push('CCPA_CPRA_SERVICE_PROVIDER_ADDENDUM');
  }
  if (jSet.has('VN')) {
    mechanisms.push('VN_PDPD_DECREE_13_2023_ADDENDUM');
    if (involvesCrossBorderThirdCountry) {
      mechanisms.push('VN_PDPD_ART_25_CROSS_BORDER_DOSSIER');
    }
  }
  if (jSet.has('SG') || jSet.has('APAC')) {
    mechanisms.push('SG_PDPA_TRANSFER_LIMITATION_CLAUSE');
  }

  const tiaRequired = (jSet.has('EU') || jSet.has('UK') || jSet.has('CH') || jSet.has('VN')) && involvesCrossBorderThirdCountry;

  return {
    mechanisms: [...new Set(mechanisms)],
    sccModule: jSet.has('EU') || jSet.has('GLOBAL') ? sccModule : null,
    processorCountry,
    processorIsThirdCountry,
    thirdCountrySubprocessorCount: thirdCountrySubprocessors.length,
    thirdCountrySubprocessors: thirdCountrySubprocessors.map((s) => ({
      id: s.id,
      name: s.name,
      country: s.country,
      transferMechanism: s.transferMechanism
    })),
    tiaRequired,
    schremsIISupplementaryMeasures: tiaRequired
      ? [
          'TLS 1.3 encryption in transit with PFS and AES-256-GCM encryption at rest with customer-isolated key hierarchy',
          'Strict government data-request challenge policy and transparency notice obligation unless legally prohibited',
          'Data minimization, logical multi-tenant isolation, and automated retention purge schedules'
        ]
      : []
  };
}

function evaluateRedlinePlaybook(deviations = {}, workspace = {}) {
  const standardBreachHours = Number(workspace.standardBreachNoticeHours || 48);
  const standardDeletionDays = Number(workspace.standardDeletionSlaDays || 30);
  const standardCapMult = Number(workspace.standardLiabilityCapMultiplier || 2);

  const findings = [];
  let riskScore = 0;

  const breachHours = deviations.breachNoticeHours !== undefined && deviations.breachNoticeHours !== null
    ? Number(deviations.breachNoticeHours)
    : standardBreachHours;
  if (Number.isFinite(breachHours) && breachHours < standardBreachHours) {
    if (breachHours <= 12) {
      riskScore += 35;
      findings.push({
        code: 'BREACH_SLA_EXTREME',
        severity: 'HIGH',
        clause: 'Security Breach Notification SLA',
        standard: `${standardBreachHours} hours`,
        requested: `${breachHours} hours`,
        impact: 'Requires 24/7 SOC paging escalation; high operational default risk under GDPR Art. 33(2).'
      });
    } else if (breachHours < 24) {
      riskScore += 25;
      findings.push({
        code: 'BREACH_SLA_TIGHT',
        severity: 'HIGH',
        clause: 'Security Breach Notification SLA',
        standard: `${standardBreachHours} hours`,
        requested: `${breachHours} hours`,
        impact: 'Tighter than 24h incident triage threshold; requires DPO/Legal sign-off.'
      });
    } else {
      riskScore += 10;
      findings.push({
        code: 'BREACH_SLA_ACCELERATED',
        severity: 'MEDIUM',
        clause: 'Security Breach Notification SLA',
        standard: `${standardBreachHours} hours`,
        requested: `${breachHours} hours`,
        impact: 'Faster than standard 48h SLA but manageable within SOC playbook.'
      });
    }
  }

  const liabilityMode = String(deviations.liabilityCapMode || 'standard').toLowerCase();
  const capMult = deviations.liabilityCapMultiplier !== undefined && deviations.liabilityCapMultiplier !== null
    ? Number(deviations.liabilityCapMultiplier)
    : standardCapMult;
  if (liabilityMode === 'unlimited' || capMult === 0) {
    riskScore += 50;
    findings.push({
      code: 'LIABILITY_UNLIMITED',
      severity: 'CRITICAL',
      clause: 'Data Protection Liability Super-Cap',
      standard: `${standardCapMult}x 12-month ARR`,
      requested: 'Unlimited Liability',
      impact: 'Uncapped existential balance-sheet exposure; requires explicit Dual-Control SoD Executive/DPO Waiver.'
    });
  } else if (Number.isFinite(capMult) && capMult > standardCapMult) {
    const sev = capMult >= 5 ? 'HIGH' : 'MEDIUM';
    riskScore += capMult >= 5 ? 30 : 15;
    findings.push({
      code: 'LIABILITY_SUPERCAP_ELEVATED',
      severity: sev,
      clause: 'Data Protection Liability Super-Cap',
      standard: `${standardCapMult}x 12-month ARR`,
      requested: `${capMult}x 12-month ARR`,
      impact: 'Exceeds standard data protection super-cap policy.'
    });
  }

  const deletionDays = deviations.deletionSlaDays !== undefined && deviations.deletionSlaDays !== null
    ? Number(deviations.deletionSlaDays)
    : standardDeletionDays;
  if (Number.isFinite(deletionDays) && deletionDays < 14) {
    riskScore += 20;
    findings.push({
      code: 'DELETION_SLA_AGGRESSIVE',
      severity: 'MEDIUM',
      clause: 'Post-Termination Return & Deletion SLA',
      standard: `${standardDeletionDays} days`,
      requested: `${deletionDays} days`,
      impact: 'Shorter than immutable backup retention rotation window (14-30 days).'
    });
  }

  if (deviations.unrestrictedOnsiteAudit === true) {
    riskScore += 30;
    findings.push({
      code: 'AUDIT_UNRESTRICTED_ONSITE',
      severity: 'HIGH',
      clause: 'Customer Audit Rights (GDPR Art. 28(3)(h))',
      standard: 'SOC2/ISO27001 report first; max 1x/year remote/scoped with 30d notice at customer cost',
      requested: 'Unrestricted physical on-site audit without prior notice',
      impact: 'Creates multi-tenant confidentiality exposure and unbudgeted engineering disruption.'
    });
  }

  if (deviations.subprocessorNoticeDays !== undefined && Number(deviations.subprocessorNoticeDays) > 45) {
    riskScore += 15;
    findings.push({
      code: 'SUBPROCESSOR_NOTICE_EXTENDED',
      severity: 'MEDIUM',
      clause: 'Subprocessor Change Notice Window',
      standard: `${workspace.defaultSubprocessorNoticeDays || 30} days`,
      requested: `${Number(deviations.subprocessorNoticeDays)} days`,
      impact: 'Delays infrastructure vendor onboarding beyond standard 30-day statutory window.'
    });
  }

  if (deviations.includesSpecialCategoryData === true) {
    riskScore += 20;
    findings.push({
      code: 'SPECIAL_CATEGORY_ART9_DATA',
      severity: 'HIGH',
      clause: 'GDPR Art. 9 Special Category / Sensitive Personal Data',
      standard: 'Standard B2B business contact & SaaS telemetry data only',
      requested: 'Special category data (Health/Biometric/Financial Sensitive)',
      impact: 'Triggers mandatory enhanced Annex II TOMs and documented DPIA/TIA verification.'
    });
  }

  riskScore = Math.min(100, riskScore);
  let riskTier = 'LOW';
  if (riskScore >= 50 || findings.some((f) => f.severity === 'CRITICAL')) {
    riskTier = 'CRITICAL';
  } else if (riskScore >= 25 || findings.some((f) => f.severity === 'HIGH')) {
    riskTier = 'HIGH';
  } else if (riskScore > 0) {
    riskTier = 'MEDIUM';
  }

  const requiresSoDWaiver = Boolean(
    workspace.requireDualControlOnHighRedline !== false && (riskTier === 'HIGH' || riskTier === 'CRITICAL')
  );

  const normalizedDeviations = {
    breachNoticeHours: breachHours,
    liabilityCapMode: liabilityMode,
    liabilityCapMultiplier: capMult,
    deletionSlaDays: deletionDays,
    unrestrictedOnsiteAudit: Boolean(deviations.unrestrictedOnsiteAudit),
    subprocessorNoticeDays: Number(deviations.subprocessorNoticeDays || workspace.defaultSubprocessorNoticeDays || 30),
    includesSpecialCategoryData: Boolean(deviations.includesSpecialCategoryData),
    customNotes: String(deviations.customNotes || '').slice(0, 600)
  };

  return {
    riskScore,
    riskTier,
    requiresSoDWaiver,
    deviationHash: sha256Hex(canonicalJson(normalizedDeviations)),
    normalizedDeviations,
    findings
  };
}

function assembleAnnexes({ agreement, workspace, tomsCatalog, activeSubprocessors, transferProfile }) {
  const annexI = {
    title: 'Annex I — Description of Processing & Parties',
    dataExporter: {
      legalName: agreement.customerLegalName,
      slug: agreement.customerSlug,
      role: agreement.customerRole === 'processor' ? 'Data Processor (Sub-Exporter)' : 'Data Controller',
      jurisdictions: agreement.jurisdictions,
      contactEmail: agreement.customerContactEmail
    },
    dataImporter: {
      legalName: workspace.processorLegalName,
      role: agreement.customerRole === 'processor' ? 'Sub-Processor' : 'Data Processor',
      jurisdiction: workspace.processorJurisdiction,
      address: workspace.processorAddress,
      dpoName: workspace.dpoName,
      dpoEmail: workspace.dpoEmail
    },
    processingDetails: {
      subjectMatter: agreement.processingScope.subjectMatter,
      duration: agreement.processingScope.duration,
      natureAndPurpose: agreement.processingScope.natureAndPurpose,
      dataSubjectCategories: agreement.processingScope.dataSubjectCategories,
      personalDataCategories: agreement.processingScope.personalDataCategories,
      specialCategoryData: Boolean(agreement.redlineEvaluation.normalizedDeviations.includesSpecialCategoryData),
      retentionAndDeletionSlaDays: agreement.redlineEvaluation.normalizedDeviations.deletionSlaDays,
      breachNotificationSlaHours: agreement.redlineEvaluation.normalizedDeviations.breachNoticeHours
    }
  };

  const tomsSnapshot = (tomsCatalog || []).map((t) => ({
    code: t.code,
    category: t.category,
    control: t.control,
    standardRef: t.standardRef,
    verifiedAt: t.verifiedAt
  }));

  const annexII = {
    title: 'Annex II — Technical & Organizational Security Measures (TOMs)',
    controls: tomsSnapshot,
    tomsHash: sha256Hex(canonicalJson(tomsSnapshot))
  };

  const subSnapshot = (activeSubprocessors || []).map((s) => ({
    id: s.id,
    name: s.name,
    legalEntity: s.legalEntity,
    country: s.country,
    purpose: s.purpose,
    dataCategories: s.dataCategories,
    transferMechanism: s.transferMechanism,
    securityCertifications: s.securityCertifications
  }));

  const annexIII = {
    title: 'Annex III — Authorized Subprocessors',
    noticeWindowDays: agreement.redlineEvaluation.normalizedDeviations.subprocessorNoticeDays,
    subprocessors: subSnapshot,
    subprocessorListHash: sha256Hex(canonicalJson(subSnapshot))
  };

  const annexIV = {
    title: 'Annex IV — Cross-Border Transfer Mechanisms & Schrems II TIA Summary',
    mechanisms: transferProfile.mechanisms,
    sccModule: transferProfile.sccModule,
    tiaRequired: transferProfile.tiaRequired,
    thirdCountrySubprocessorCount: transferProfile.thirdCountrySubprocessorCount,
    supplementaryMeasures: transferProfile.schremsIISupplementaryMeasures
  };

  const bundle = { annexI, annexII, annexIII, annexIV };
  return {
    ...bundle,
    annexSnapshotSha256: sha256Hex(canonicalJson(bundle))
  };
}

function createTemplate(store, input, actor = 'system') {
  const name = String(input.name || '').trim();
  if (!name) {
    return { error: 'Template name is required', code: 'TEMPLATE_NAME_REQUIRED', status: 400 };
  }
  const version = String(input.version || '2026.1').trim();
  const body = String(input.body || '').trim();
  if (!body) {
    return { error: 'Template legal body is required', code: 'TEMPLATE_BODY_REQUIRED', status: 400 };
  }
  const jurisdictions = normalizeJurisdictions(input.jurisdictions || ['EU', 'UK', 'US']);
  const template = {
    id: randomId('tpl'),
    name: name.slice(0, 120),
    version: version.slice(0, 32),
    jurisdictions,
    defaultRole: VALID_CUSTOMER_ROLES.has(input.defaultRole) ? input.defaultRole : 'controller',
    body,
    bodySha256: sha256Hex(body),
    active: input.active !== false,
    createdBy: actor,
    createdAt: new Date().toISOString()
  };
  store.state.templates.push(template);
  store.appendAudit({
    action: 'dpa_template.created',
    actor,
    resourceType: 'dpa_template',
    resourceId: template.id,
    details: { name: template.name, version: template.version, bodySha256: template.bodySha256 }
  });
  store.save();
  return { template };
}

function createAgreement(store, input, actor = 'system') {
  const customerLegalName = String(input.customerLegalName || '').trim();
  if (!customerLegalName) {
    return { error: 'customerLegalName is required', code: 'CUSTOMER_NAME_REQUIRED', status: 400 };
  }
  const customerSlug = normalizeSlug(input.customerSlug || customerLegalName);
  if (!isValidSlug(customerSlug)) {
    return { error: 'Invalid customerSlug', code: 'INVALID_SLUG', status: 400 };
  }
  const customerContactEmail = String(input.customerContactEmail || '').trim().toLowerCase();
  if (!customerContactEmail || !customerContactEmail.includes('@')) {
    return { error: 'Valid customerContactEmail is required', code: 'INVALID_EMAIL', status: 400 };
  }

  const template = input.templateId
    ? store.state.templates.find((t) => t.id === input.templateId)
    : store.state.templates.find((t) => t.active) || store.state.templates[0];
  if (!template) {
    return { error: 'No DPA template found', code: 'TEMPLATE_NOT_FOUND', status: 404 };
  }

  const jurisdictions = normalizeJurisdictions(input.jurisdictions || template.jurisdictions);
  const customerRole = VALID_CUSTOMER_ROLES.has(input.customerRole) ? input.customerRole : template.defaultRole;
  const activeSubprocessors = store.state.subprocessors.filter((s) => s.status === 'active');

  const transferProfile = determineTransferMechanisms({
    jurisdictions,
    customerRole,
    processorJurisdiction: store.state.workspace.processorJurisdiction,
    activeSubprocessors
  });

  const redlineEvaluation = evaluateRedlinePlaybook(input.deviations || {}, store.state.workspace);
  const annualArrCents = Math.max(0, Math.round(Number(input.annualArrCents || 0)));

  const processingScope = {
    subjectMatter: String(input.subjectMatter || 'Enterprise B2B SaaS cloud platform hosting, analytics, and customer support').slice(0, 300),
    duration: String(input.duration || 'Duration of the Master Subscription Agreement plus statutory deletion window').slice(0, 200),
    natureAndPurpose: String(input.natureAndPurpose || 'Automated hosting, storage, indexing, transmission, and processing of Customer Data per instructions').slice(0, 400),
    dataSubjectCategories: Array.isArray(input.dataSubjectCategories) && input.dataSubjectCategories.length > 0
      ? input.dataSubjectCategories.map((x) => String(x).trim()).filter(Boolean)
      : ['Customer Employees & Authorized Users', 'Customer End-Clients & Business Contacts'],
    personalDataCategories: Array.isArray(input.personalDataCategories) && input.personalDataCategories.length > 0
      ? input.personalDataCategories.map((x) => String(x).trim()).filter(Boolean)
      : ['Identity & Contact Data (Name, Work Email, Role)', 'Authentication & Audit Logs', 'Application Content & Telemetry']
  };

  const nowIso = new Date().toISOString();
  const expiresAt = input.expiresAt || new Date(Date.now() + 365 * 86400 * 1000).toISOString();

  const agreement = {
    id: randomId('dpa'),
    referenceCode: `DPA-${new Date().getUTCFullYear()}-${String(store.state.agreements.length + 1).padStart(4, '0')}`,
    customerSlug,
    customerLegalName: customerLegalName.slice(0, 140),
    customerContactName: String(input.customerContactName || 'Privacy & Legal Representative').slice(0, 100),
    customerContactEmail,
    customerRole,
    annualArrCents,
    jurisdictions,
    templateId: template.id,
    templateName: template.name,
    templateVersion: template.version,
    templateBodySha256: template.bodySha256,
    processingScope,
    transferProfile,
    redlineEvaluation,
    status: 'draft',
    sentAt: null,
    customerSignature: null,
    processorSignature: null,
    executedAt: null,
    expiresAt,
    tomsReviewedAt: nowIso,
    executionCertId: null,
    executionCertToken: null,
    createdBy: actor,
    createdAt: nowIso,
    updatedAt: nowIso
  };

  agreement.annexes = assembleAnnexes({
    agreement,
    workspace: store.state.workspace,
    tomsCatalog: store.state.tomsCatalog,
    activeSubprocessors,
    transferProfile
  });

  const renderedText = renderZeroEvalTemplate(template.body, {
    referenceCode: agreement.referenceCode,
    customerLegalName: agreement.customerLegalName,
    customerRole: agreement.customerRole.toUpperCase(),
    processorLegalName: store.state.workspace.processorLegalName,
    processorAddress: store.state.workspace.processorAddress,
    dpoName: store.state.workspace.dpoName,
    dpoEmail: store.state.workspace.dpoEmail,
    jurisdictions: agreement.jurisdictions.join(', '),
    transferMechanisms: agreement.transferProfile.mechanisms.join(', '),
    breachNoticeHours: agreement.redlineEvaluation.normalizedDeviations.breachNoticeHours,
    deletionSlaDays: agreement.redlineEvaluation.normalizedDeviations.deletionSlaDays,
    subprocessorNoticeDays: agreement.redlineEvaluation.normalizedDeviations.subprocessorNoticeDays,
    liabilityCapSummary:
      agreement.redlineEvaluation.normalizedDeviations.liabilityCapMode === 'unlimited'
        ? 'UNLIMITED (Requires Dual-Control Executive/DPO Waiver)'
        : `${agreement.redlineEvaluation.normalizedDeviations.liabilityCapMultiplier}x 12-Month ARR`
  });

  agreement.renderedLegalText = renderedText;
  agreement.documentSha256 = sha256Hex(`${renderedText}|${agreement.annexes.annexSnapshotSha256}`);

  store.state.agreements.push(agreement);
  store.appendAudit({
    action: 'dpa.created',
    actor,
    resourceType: 'dpa',
    resourceId: agreement.id,
    details: {
      customerSlug: agreement.customerSlug,
      jurisdictions: agreement.jurisdictions,
      riskTier: agreement.redlineEvaluation.riskTier,
      riskScore: agreement.redlineEvaluation.riskScore,
      documentSha256: agreement.documentSha256
    }
  });
  store.save();
  return { agreement };
}

function sendAgreementToCustomer(store, agreementId, actor = 'system') {
  const agreement = store.state.agreements.find((a) => a.id === agreementId);
  if (!agreement) {
    return { error: 'Agreement not found', code: 'DPA_NOT_FOUND', status: 404 };
  }
  if (agreement.status !== 'draft' && agreement.status !== 'sent_to_customer') {
    return {
      error: `Cannot send agreement in status "${agreement.status}"`,
      code: 'INVALID_DPA_TRANSITION',
      status: 409
    };
  }
  agreement.status = 'sent_to_customer';
  agreement.sentAt = new Date().toISOString();
  agreement.updatedAt = agreement.sentAt;
  store.appendAudit({
    action: 'dpa.sent_to_customer',
    actor,
    resourceType: 'dpa',
    resourceId: agreement.id,
    details: { customerSlug: agreement.customerSlug, customerContactEmail: agreement.customerContactEmail }
  });
  store.save();
  return { agreement };
}

function recordCustomerSignature(store, agreementId, sigInput, actor = 'customer-portal') {
  const agreement = store.state.agreements.find((a) => a.id === agreementId);
  if (!agreement) {
    return { error: 'Agreement not found', code: 'DPA_NOT_FOUND', status: 404 };
  }
  if (agreement.status !== 'sent_to_customer' && agreement.status !== 'draft') {
    return {
      error: `Agreement in status "${agreement.status}" cannot accept customer signature`,
      code: 'INVALID_DPA_TRANSITION',
      status: 409
    };
  }
  const signerName = String(sigInput.signerName || '').trim();
  const signerTitle = String(sigInput.signerTitle || 'Authorized Signatory').trim();
  const signerEmail = String(sigInput.signerEmail || agreement.customerContactEmail).trim().toLowerCase();
  if (!signerName) {
    return { error: 'signerName is required', code: 'SIGNER_NAME_REQUIRED', status: 400 };
  }
  const signedAt = new Date().toISOString();
  const signatureDigest = sha256Hex(
    canonicalJson({
      agreementId: agreement.id,
      documentSha256: agreement.documentSha256,
      signerName,
      signerTitle,
      signerEmail,
      signedAt
    })
  );
  agreement.customerSignature = {
    signerName: signerName.slice(0, 120),
    signerTitle: signerTitle.slice(0, 100),
    signerEmail,
    ipAddress: String(sigInput.ipAddress || 'unknown').slice(0, 64),
    signedAt,
    signatureDigest,
    acceptedSubprocessors: sigInput.acceptedSubprocessors !== false
  };
  agreement.status = 'customer_signed';
  agreement.updatedAt = signedAt;

  // Auto-subscribe customer contact to subprocessor change notices if not already subscribed
  const existingSub = store.state.subprocessorSubscribers.find(
    (s) => s.email.toLowerCase() === signerEmail && s.active
  );
  if (!existingSub) {
    store.state.subprocessorSubscribers.push({
      id: randomId('subscr'),
      customerSlug: agreement.customerSlug,
      customerLegalName: agreement.customerLegalName,
      email: signerEmail,
      agreementId: agreement.id,
      source: 'dpa_countersign',
      active: true,
      subscribedAt: signedAt
    });
  }

  store.appendAudit({
    action: 'dpa.customer_signed',
    actor,
    resourceType: 'dpa',
    resourceId: agreement.id,
    details: { customerSlug: agreement.customerSlug, signerEmail, signatureDigest }
  });
  store.save();
  return { agreement };
}

function hasActiveWaiverForAgreement(store, agreement) {
  const nowMs = Date.now();
  return store.state.waivers.find(
    (w) =>
      w.agreementId === agreement.id &&
      w.status === 'approved' &&
      w.deviationHash === agreement.redlineEvaluation.deviationHash &&
      (!w.expiresAt || Date.parse(w.expiresAt) > nowMs)
  );
}

function counterSignAndExecuteDpa(store, agreementId, sigInput, actor = 'system', actorRole = 'dpo') {
  const agreement = store.state.agreements.find((a) => a.id === agreementId);
  if (!agreement) {
    return { error: 'Agreement not found', code: 'DPA_NOT_FOUND', status: 404 };
  }
  if (agreement.status !== 'customer_signed') {
    return {
      error: `Customer must sign before processor counter-sign (current status: "${agreement.status}")`,
      code: 'CUSTOMER_SIGNATURE_REQUIRED',
      status: 409
    };
  }

  // Enforce Dual-Control SoD Waiver on HIGH/CRITICAL redlines before execution
  const approvedWaiver = hasActiveWaiverForAgreement(store, agreement);
  if (agreement.redlineEvaluation.requiresSoDWaiver && !approvedWaiver) {
    return {
      error: `Agreement has ${agreement.redlineEvaluation.riskTier} redline risk (score ${agreement.redlineEvaluation.riskScore}) and requires an approved Dual-Control SoD Waiver bound to deviationHash ${agreement.redlineEvaluation.deviationHash} before execution`,
      code: 'REDLINE_WAIVER_REQUIRED',
      status: 409,
      details: {
        riskTier: agreement.redlineEvaluation.riskTier,
        riskScore: agreement.redlineEvaluation.riskScore,
        deviationHash: agreement.redlineEvaluation.deviationHash,
        findings: agreement.redlineEvaluation.findings
      }
    };
  }

  const signerName = String(sigInput.signerName || store.state.workspace.dpoName || 'Data Protection Officer').trim();
  const signerTitle = String(sigInput.signerTitle || 'Data Protection Officer').trim();
  const signerEmail = String(sigInput.signerEmail || store.state.workspace.dpoEmail || actor).trim().toLowerCase();
  const executedAt = new Date().toISOString();

  agreement.processorSignature = {
    signerName: signerName.slice(0, 120),
    signerTitle: signerTitle.slice(0, 100),
    signerEmail,
    actorRole,
    signedAt: executedAt,
    signatureDigest: sha256Hex(
      canonicalJson({
        agreementId: agreement.id,
        documentSha256: agreement.documentSha256,
        customerSignatureDigest: agreement.customerSignature.signatureDigest,
        signerEmail,
        executedAt
      })
    )
  };
  agreement.status = 'executed';
  agreement.executedAt = executedAt;
  agreement.updatedAt = executedAt;

  const signingKey = store.getActiveSigningKey();
  const cert = signEd25519Certificate(
    'DPAC1',
    {
      workspaceId: store.state.workspace.id,
      agreementId: agreement.id,
      referenceCode: agreement.referenceCode,
      customerSlug: agreement.customerSlug,
      customerLegalName: agreement.customerLegalName,
      customerRole: agreement.customerRole,
      jurisdictions: agreement.jurisdictions,
      transferMechanisms: agreement.transferProfile.mechanisms,
      sccModule: agreement.transferProfile.sccModule,
      templateVersion: agreement.templateVersion,
      templateBodySha256: agreement.templateBodySha256,
      annexSnapshotSha256: agreement.annexes.annexSnapshotSha256,
      tomsHash: agreement.annexes.annexII.tomsHash,
      subprocessorListHash: agreement.annexes.annexIII.subprocessorListHash,
      documentSha256: agreement.documentSha256,
      redlineRiskTier: agreement.redlineEvaluation.riskTier,
      waiverCertId: approvedWaiver ? approvedWaiver.certId : null,
      customerSignatory: agreement.customerSignature.signerEmail,
      processorSignatory: agreement.processorSignature.signerEmail,
      executedAt,
      expiresAt: agreement.expiresAt
    },
    signingKey
  );

  agreement.executionCertId = cert.certId;
  agreement.executionCertToken = cert.token;

  store.recordCertificate(cert, {
    agreementId: agreement.id,
    customerSlug: agreement.customerSlug,
    referenceCode: agreement.referenceCode
  });

  store.appendAudit({
    action: 'dpa.executed',
    actor,
    resourceType: 'dpa',
    resourceId: agreement.id,
    details: {
      customerSlug: agreement.customerSlug,
      certId: cert.certId,
      documentSha256: agreement.documentSha256,
      waiverCertId: approvedWaiver ? approvedWaiver.certId : null
    }
  });
  store.save();
  return { agreement, certificate: cert };
}

function updateTomsCatalog(store, controls, actor = 'system') {
  if (!Array.isArray(controls) || controls.length === 0) {
    return { error: 'Non-empty controls array is required', code: 'TOMS_INVALID', status: 400 };
  }
  const now = new Date().toISOString();
  const normalized = controls.map((c, idx) => ({
    code: String(c.code || `TOM-${String(idx + 1).padStart(2, '0')}`).trim().slice(0, 32),
    category: String(c.category || 'Security Control').trim().slice(0, 64),
    control: String(c.control || '').trim().slice(0, 400),
    standardRef: String(c.standardRef || 'SOC2 CC6.1 / ISO 27001 A.8').trim().slice(0, 80),
    verifiedAt: c.verifiedAt || now
  })).filter((c) => c.control.length > 0);

  if (normalized.length === 0) {
    return { error: 'At least one valid TOM control description is required', code: 'TOMS_EMPTY', status: 400 };
  }

  store.state.tomsCatalog = normalized;
  const tomsHash = sha256Hex(canonicalJson(normalized));
  store.appendAudit({
    action: 'toms_catalog.updated',
    actor,
    resourceType: 'toms_catalog',
    resourceId: tomsHash.slice(0, 16),
    details: { controlCount: normalized.length, tomsHash }
  });
  store.save();
  return { tomsCatalog: normalized, tomsHash };
}

module.exports = {
  EU_ADEQUATE_COUNTRIES,
  VALID_JURISDICTIONS,
  VALID_CUSTOMER_ROLES,
  VALID_STATUSES,
  renderZeroEvalTemplate,
  normalizeJurisdictions,
  determineTransferMechanisms,
  evaluateRedlinePlaybook,
  assembleAnnexes,
  createTemplate,
  createAgreement,
  sendAgreementToCustomer,
  recordCustomerSignature,
  hasActiveWaiverForAgreement,
  counterSignAndExecuteDpa,
  updateTomsCatalog
};
