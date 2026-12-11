'use strict';

const {
  canAccessMemberState,
  generateId,
  issueCertificate,
  hashPin,
  verifyPin,
  issuePortalToken,
  appendAudit,
  ensureSigningKeys,
} = require('./security');
const {
  EU_MEMBER_STATES,
  QTSP_SERVICE_TYPES,
  QTSP_STATUSES,
  NON_WAIVABLE_PROHIBITIONS,
  ALLOWED_WAIVER_TYPES,
  computeBps,
  validateLei,
  validateEudiRpId,
  classifyMandatoryAcceptance,
  lintPurposeAttributes,
  verifySdJwtPresentation,
  verifyMdocPresentation,
  evaluateQtspStatus,
  validateQualifiedSignature,
  evaluateIncidentSla,
} = require('./eidas-engine');

const RADAR_COOLDOWN_MS = 24 * 3600_000;

function assertMemberStateAccess(actor, memberState) {
  if (!canAccessMemberState(actor, memberState)) {
    const err = new Error(`Member State scope violation: actor (${actor.memberStateScope}) cannot access ${memberState}`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_FORBIDDEN';
    throw err;
  }
}

function assertNotFrozen(state) {
  if (state.governance && state.governance.supervisoryFreeze) {
    const err = new Error(`EU eIDAS Supervisory Freeze active: ${state.governance.freezeReason || 'Regulatory Hold'}`);
    err.status = 423;
    err.code = 'SUPERVISORY_FREEZE_ACTIVE';
    throw err;
  }
}

function registerRelyingParty(state, input, actor) {
  assertNotFrozen(state);
  const memberState = String(input.memberState || 'DE').trim().toUpperCase();
  if (!EU_MEMBER_STATES.has(memberState)) {
    const err = new Error(`Invalid EU Member State: ${memberState}`);
    err.status = 400;
    err.code = 'INVALID_MEMBER_STATE';
    throw err;
  }
  assertMemberStateAccess(actor, memberState);

  const rpIdCheck = validateEudiRpId(input.eudiRpId);
  if (!rpIdCheck.valid) {
    const err = new Error(rpIdCheck.error);
    err.status = 400;
    err.code = rpIdCheck.code;
    throw err;
  }
  if (rpIdCheck.memberState !== memberState) {
    const err = new Error(`EUDI RP ID Member State (${rpIdCheck.memberState}) mismatches memberState (${memberState})`);
    err.status = 400;
    err.code = 'RP_MEMBER_STATE_MISMATCH';
    throw err;
  }

  const leiCheck = validateLei(input.lei);
  if (!leiCheck.valid) {
    const err = new Error(leiCheck.error);
    err.status = 400;
    err.code = leiCheck.code;
    throw err;
  }

  const sectorInfo = classifyMandatoryAcceptance({
    sector: input.sector || 'BANKING_FINANCE',
    euMonthlyActiveUsers: input.euMonthlyActiveUsers || 0,
    memberState,
  });
  if (!sectorInfo.valid) {
    const err = new Error(sectorInfo.error);
    err.status = 400;
    err.code = sectorInfo.code;
    throw err;
  }

  const purposeLint = lintPurposeAttributes({
    purpose: input.purpose || 'PSD2_SCA_LOGIN',
    requestedAttributes: input.requestedAttributes || [],
    unlinkabilityMode: input.unlinkabilityMode || 'EPHEMERAL_PAIRWISE',
    walletFeeEurCents: input.walletFeeEurCents !== undefined ? input.walletFeeEurCents : 0,
    supportsPseudonyms: input.supportsPseudonyms !== undefined ? Boolean(input.supportsPseudonyms) : true,
    legalBasisRef: input.legalBasisRef || '',
    privacyDashboardEnabled: input.privacyDashboardEnabled !== undefined ? Boolean(input.privacyDashboardEnabled) : true,
  });

  const rp = {
    id: input.id || generateId('rp'),
    name: String(input.name || '').trim() || `Relying Party ${rpIdCheck.registryNumber}`,
    eudiRpId: rpIdCheck.normalized,
    lei: leiCheck.normalized,
    memberState,
    sector: sectorInfo.sector,
    mandatoryAcceptance: sectorInfo.mandatoryAcceptance,
    mandatoryDeadline: sectorInfo.mandatoryDeadline,
    statutoryBasis: sectorInfo.statutoryBasis,
    euMonthlyActiveUsers: sectorInfo.euMonthlyActiveUsers,
    purpose: purposeLint.purpose,
    requestedAttributes: Array.isArray(input.requestedAttributes) ? input.requestedAttributes.map((a) => String(a).trim()) : [],
    unlinkabilityMode: purposeLint.unlinkabilityMode,
    walletFeeEurCents: purposeLint.walletFeeEurCents,
    supportsPseudonyms: input.supportsPseudonyms !== undefined ? Boolean(input.supportsPseudonyms) : true,
    privacyDashboardEnabled: input.privacyDashboardEnabled !== undefined ? Boolean(input.privacyDashboardEnabled) : true,
    legalBasisRef: String(input.legalBasisRef || '').trim(),
    supportedFormats: Array.isArray(input.supportedFormats) && input.supportedFormats.length > 0
      ? input.supportedFormats
      : ['SD_JWT_VC', 'ISO_18013_5_MDOC'],
    linkedQtspIds: Array.isArray(input.linkedQtspIds) ? input.linkedQtspIds : [],
    purposeLint,
    registrationStatus: 'PENDING_CERTIFICATION',
    certification: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };

  if (!Array.isArray(state.relyingParties)) state.relyingParties = [];
  if (state.relyingParties.some((existing) => existing.eudiRpId === rp.eudiRpId)) {
    const err = new Error(`EUDI RP ID ${rp.eudiRpId} is already registered`);
    err.status = 409;
    err.code = 'DUPLICATE_EUDI_RP_ID';
    throw err;
  }
  state.relyingParties.push(rp);
  appendAudit(state, 'RELYING_PARTY_REGISTERED', actor, {
    rpId: rp.id,
    eudiRpId: rp.eudiRpId,
    memberState,
    purposeCompliant: purposeLint.compliant,
  });
  return rp;
}

function updateRelyingPartyPolicy(state, rpId, input, actor) {
  assertNotFrozen(state);
  const rp = (state.relyingParties || []).find((r) => r.id === rpId);
  if (!rp) {
    const err = new Error(`Relying Party ${rpId} not found`);
    err.status = 404;
    err.code = 'RP_NOT_FOUND';
    throw err;
  }
  assertMemberStateAccess(actor, rp.memberState);

  if (input.purpose !== undefined) rp.purpose = String(input.purpose).trim().toUpperCase();
  if (Array.isArray(input.requestedAttributes)) rp.requestedAttributes = input.requestedAttributes.map((a) => String(a).trim());
  if (input.unlinkabilityMode !== undefined) rp.unlinkabilityMode = String(input.unlinkabilityMode).trim().toUpperCase();
  if (input.walletFeeEurCents !== undefined) rp.walletFeeEurCents = String(input.walletFeeEurCents);
  if (input.supportsPseudonyms !== undefined) rp.supportsPseudonyms = Boolean(input.supportsPseudonyms);
  if (input.privacyDashboardEnabled !== undefined) rp.privacyDashboardEnabled = Boolean(input.privacyDashboardEnabled);
  if (input.legalBasisRef !== undefined) rp.legalBasisRef = String(input.legalBasisRef).trim();
  if (Array.isArray(input.linkedQtspIds)) rp.linkedQtspIds = input.linkedQtspIds;

  rp.purposeLint = lintPurposeAttributes({
    purpose: rp.purpose,
    requestedAttributes: rp.requestedAttributes,
    unlinkabilityMode: rp.unlinkabilityMode,
    walletFeeEurCents: rp.walletFeeEurCents,
    supportsPseudonyms: rp.supportsPseudonyms,
    legalBasisRef: rp.legalBasisRef,
    privacyDashboardEnabled: rp.privacyDashboardEnabled,
  });
  rp.updatedAt = new Date().toISOString();
  rp.updatedBy = actor.id;

  appendAudit(state, 'RELYING_PARTY_POLICY_UPDATED', actor, {
    rpId: rp.id,
    purposeCompliant: rp.purposeLint.compliant,
    criticalCount: rp.purposeLint.criticalCount,
  });
  return rp;
}

function certifyRelyingParty(state, rpId, actor, notes = '') {
  assertNotFrozen(state);
  const rp = (state.relyingParties || []).find((r) => r.id === rpId);
  if (!rp) {
    const err = new Error(`Relying Party ${rpId} not found`);
    err.status = 404;
    err.code = 'RP_NOT_FOUND';
    throw err;
  }
  assertMemberStateAccess(actor, rp.memberState);
  if (rp.createdBy === actor.id) {
    const err = new Error('Dual-Control SoD violation: RP creator cannot self-certify Art. 5b registration');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  if (!rp.purposeLint || !rp.purposeLint.compliant) {
    const err = new Error('Cannot certify Relying Party with critical Art. 5b/5a data-minimization or unlinkability violations');
    err.status = 409;
    err.code = 'RP_PURPOSE_VIOLATIONS_OPEN';
    throw err;
  }

  const cert = issueCertificate(state, 'EDRP1', {
    rpId: rp.id,
    eudiRpId: rp.eudiRpId,
    lei: rp.lei,
    memberState: rp.memberState,
    sector: rp.sector,
    purpose: rp.purpose,
    requestedAttributes: rp.requestedAttributes,
    unlinkabilityMode: rp.unlinkabilityMode,
    certifiedBy: actor.id,
    notes: String(notes || '').trim(),
  });

  rp.registrationStatus = 'CERTIFIED';
  rp.certification = {
    certifiedAt: cert.payload.issuedAt,
    certifiedBy: actor.id,
    certificate: cert.certificate,
    kid: cert.kid,
    notes: String(notes || '').trim(),
  };

  appendAudit(state, 'RELYING_PARTY_CERTIFIED', actor, { rpId: rp.id, eudiRpId: rp.eudiRpId, kid: cert.kid });
  return { rp, certificate: cert.certificate, payload: cert.payload };
}

function registerQtsp(state, input, actor) {
  assertNotFrozen(state);
  const memberState = String(input.memberState || 'DE').trim().toUpperCase();
  if (!EU_MEMBER_STATES.has(memberState)) {
    const err = new Error(`Invalid EU Member State: ${memberState}`);
    err.status = 400;
    err.code = 'INVALID_MEMBER_STATE';
    throw err;
  }
  assertMemberStateAccess(actor, memberState);

  const leiCheck = validateLei(input.lei);
  if (!leiCheck.valid) {
    const err = new Error(leiCheck.error);
    err.status = 400;
    err.code = leiCheck.code;
    throw err;
  }

  const serviceType = String(input.serviceType || 'QCertForESig').trim();
  if (!QTSP_SERVICE_TYPES.has(serviceType)) {
    const err = new Error(`Invalid ETSI QTSP service type: ${serviceType}`);
    err.status = 400;
    err.code = 'INVALID_QTSP_SERVICE_TYPE';
    throw err;
  }

  const qualifiedStatus = String(input.qualifiedStatus || 'GRANTED').trim().toUpperCase();
  if (!QTSP_STATUSES.has(qualifiedStatus)) {
    const err = new Error(`Invalid QTSP status: ${qualifiedStatus}`);
    err.status = 400;
    err.code = 'INVALID_QTSP_STATUS';
    throw err;
  }

  const now = new Date();
  const defaultCabExpiry = new Date(now.getTime() + 365 * 86_400_000).toISOString();
  const qtsp = {
    id: input.id || generateId('qtsp'),
    name: String(input.name || '').trim() || `EU QTSP ${memberState}`,
    lei: leiCheck.normalized,
    memberState,
    serviceType,
    qualifiedStatus,
    lotlSequenceNumber: Number(input.lotlSequenceNumber || 342),
    supervisoryBody: String(input.supervisoryBody || `${memberState} National eIDAS Supervisory Body`).trim(),
    cabName: String(input.cabName || 'TÜV Informationstechnik GmbH (Accredited CAB)').trim(),
    cabAuditDate: input.cabAuditDate || now.toISOString(),
    cabAuditExpiresAt: input.cabAuditExpiresAt || defaultCabExpiry,
    issuerJwks: Array.isArray(input.issuerJwks) ? input.issuerJwks : [],
    certification: null,
    createdAt: now.toISOString(),
    createdBy: actor.id,
  };
  qtsp.evaluation = evaluateQtspStatus(qtsp);

  if (!Array.isArray(state.qtsps)) state.qtsps = [];
  state.qtsps.push(qtsp);
  appendAudit(state, 'QTSP_REGISTERED', actor, {
    qtspId: qtsp.id,
    memberState,
    serviceType,
    qualifiedStatus,
  });
  return qtsp;
}

function updateQtspStatus(state, qtspId, input, actor) {
  assertNotFrozen(state);
  const qtsp = (state.qtsps || []).find((q) => q.id === qtspId);
  if (!qtsp) {
    const err = new Error(`QTSP ${qtspId} not found`);
    err.status = 404;
    err.code = 'QTSP_NOT_FOUND';
    throw err;
  }
  assertMemberStateAccess(actor, qtsp.memberState);
  if (input.qualifiedStatus !== undefined) {
    const st = String(input.qualifiedStatus).trim().toUpperCase();
    if (!QTSP_STATUSES.has(st)) {
      const err = new Error(`Invalid QTSP status: ${st}`);
      err.status = 400;
      err.code = 'INVALID_QTSP_STATUS';
      throw err;
    }
    qtsp.qualifiedStatus = st;
  }
  if (input.cabAuditExpiresAt !== undefined) qtsp.cabAuditExpiresAt = input.cabAuditExpiresAt;
  if (input.cabAuditDate !== undefined) qtsp.cabAuditDate = input.cabAuditDate;
  qtsp.evaluation = evaluateQtspStatus(qtsp);
  qtsp.updatedAt = new Date().toISOString();
  qtsp.updatedBy = actor.id;
  appendAudit(state, 'QTSP_STATUS_UPDATED', actor, {
    qtspId: qtsp.id,
    qualifiedStatus: qtsp.qualifiedStatus,
    compliant: qtsp.evaluation.compliant,
  });
  return qtsp;
}

function certifyQtspLotl(state, qtspId, actor, notes = '') {
  assertNotFrozen(state);
  const qtsp = (state.qtsps || []).find((q) => q.id === qtspId);
  if (!qtsp) {
    const err = new Error(`QTSP ${qtspId} not found`);
    err.status = 404;
    err.code = 'QTSP_NOT_FOUND';
    throw err;
  }
  assertMemberStateAccess(actor, qtsp.memberState);
  if (qtsp.createdBy === actor.id) {
    const err = new Error('Dual-Control SoD violation: QTSP creator cannot self-certify LOTL entry');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  qtsp.evaluation = evaluateQtspStatus(qtsp);
  if (!qtsp.evaluation.compliant) {
    const err = new Error(`QTSP ${qtspId} is non-compliant: ${qtsp.evaluation.issues.join(', ')}`);
    err.status = 409;
    err.code = 'QTSP_NON_COMPLIANT';
    throw err;
  }
  const cert = issueCertificate(state, 'EDQT1', {
    qtspId: qtsp.id,
    lei: qtsp.lei,
    memberState: qtsp.memberState,
    serviceType: qtsp.serviceType,
    qualifiedStatus: qtsp.qualifiedStatus,
    lotlSequenceNumber: qtsp.lotlSequenceNumber,
    cabAuditExpiresAt: qtsp.cabAuditExpiresAt,
    certifiedBy: actor.id,
    notes: String(notes || '').trim(),
  });
  qtsp.certification = {
    certifiedAt: cert.payload.issuedAt,
    certifiedBy: actor.id,
    certificate: cert.certificate,
    kid: cert.kid,
  };
  appendAudit(state, 'QTSP_LOTL_CERTIFIED', actor, { qtspId: qtsp.id, kid: cert.kid });
  return { qtsp, certificate: cert.certificate, payload: cert.payload };
}

function collectTrustedIssuerKeys(state) {
  const sec = ensureSigningKeys(state);
  const keys = sec.signingKeys.map((k) => ({ kid: k.kid, x: k.x }));
  for (const qtsp of state.qtsps || []) {
    if (qtsp.qualifiedStatus === 'GRANTED' && Array.isArray(qtsp.issuerJwks)) {
      for (const jwk of qtsp.issuerJwks) {
        if (jwk && jwk.kid && jwk.x) keys.push({ kid: jwk.kid, x: jwk.x });
      }
    }
  }
  return keys;
}

function verifyWalletPresentation(state, input, actor) {
  assertNotFrozen(state);
  const rp = (state.relyingParties || []).find((r) => r.id === input.rpId);
  if (!rp) {
    const err = new Error(`Relying Party ${input.rpId} not found`);
    err.status = 404;
    err.code = 'RP_NOT_FOUND';
    throw err;
  }
  assertMemberStateAccess(actor, rp.memberState);

  const format = String(input.format || (input.mdoc ? 'ISO_18013_5_MDOC' : 'SD_JWT_VC')).trim().toUpperCase();
  const trustedKeys = [
    ...collectTrustedIssuerKeys(state),
    ...(Array.isArray(input.additionalTrustedKeys) ? input.additionalTrustedKeys : []),
  ];
  const revokedIndices = Array.isArray(state.revokedStatusIndices) ? state.revokedStatusIndices : [];

  let verdict;
  if (format === 'ISO_18013_5_MDOC') {
    verdict = verifyMdocPresentation({
      mdoc: input.mdoc,
      trustedKeys,
      allowedAttributes: rp.requestedAttributes,
    });
  } else {
    verdict = verifySdJwtPresentation({
      compactSdJwt: input.compactSdJwt,
      trustedKeys,
      revokedStatusIndices: revokedIndices,
      expectedNonce: input.expectedNonce || null,
      expectedAudience: input.expectedAudience || rp.eudiRpId,
      requireHolderBinding: Boolean(input.requireHolderBinding),
      allowedAttributes: rp.requestedAttributes,
    });
  }

  const record = {
    id: generateId('ver'),
    rpId: rp.id,
    eudiRpId: rp.eudiRpId,
    memberState: rp.memberState,
    format: verdict.format,
    valid: verdict.valid,
    loa: String(input.loa || 'HIGH').toUpperCase(),
    disclosedClaimNames: verdict.disclosedClaimNames || [],
    disclosedCount: verdict.disclosedCount || 0,
    holderBindingVerified: Boolean(verdict.holderBindingVerified),
    excessiveAttributes: verdict.excessiveAttributes || [],
    presentationDigest: verdict.presentationDigest || null,
    errors: verdict.errors || [],
    verifiedAt: new Date().toISOString(),
    verifiedBy: actor.id,
  };

  // Issue EDVP1 cryptographic receipt (zero raw PII stored — only disclosed claim names + digest)
  const cert = issueCertificate(state, 'EDVP1', {
    verificationId: record.id,
    rpId: rp.id,
    eudiRpId: rp.eudiRpId,
    memberState: rp.memberState,
    format: record.format,
    valid: record.valid,
    loa: record.loa,
    disclosedClaimNames: record.disclosedClaimNames,
    holderBindingVerified: record.holderBindingVerified,
    presentationDigest: record.presentationDigest,
    errors: record.errors,
  });
  record.certificate = cert.certificate;
  record.kid = cert.kid;

  if (!Array.isArray(state.verifications)) state.verifications = [];
  state.verifications.push(record);
  appendAudit(state, 'WALLET_PRESENTATION_VERIFIED', actor, {
    verificationId: record.id,
    rpId: rp.id,
    format: record.format,
    valid: record.valid,
    disclosedCount: record.disclosedCount,
  });
  return record;
}

function recordQesValidation(state, input, actor) {
  assertNotFrozen(state);
  const qtsp = (state.qtsps || []).find((q) => q.id === input.qtspId);
  const rp = input.rpId ? (state.relyingParties || []).find((r) => r.id === input.rpId) : null;
  const memberState = (rp && rp.memberState) || (qtsp && qtsp.memberState) || String(input.memberState || 'DE').toUpperCase();
  assertMemberStateAccess(actor, memberState);

  const result = validateQualifiedSignature({
    qtsp,
    signatureFormat: input.signatureFormat || 'PAdES',
    signatureLevel: input.signatureLevel || 'QES',
    documentSha256: input.documentSha256,
    signedAt: input.signedAt || new Date().toISOString(),
    certValidFrom: input.certValidFrom,
    certValidUntil: input.certValidUntil,
    qscdBacked: input.qscdBacked !== undefined ? Boolean(input.qscdBacked) : true,
    loa: input.loa || 'HIGH',
    revocationChecked: input.revocationChecked !== undefined ? Boolean(input.revocationChecked) : true,
    revocationStatus: input.revocationStatus || 'GOOD',
  });

  const record = {
    id: generateId('qes'),
    rpId: rp ? rp.id : null,
    qtspId: qtsp ? qtsp.id : String(input.qtspId || 'UNKNOWN'),
    memberState,
    documentName: String(input.documentName || 'Executed Contract.pdf').trim(),
    documentSha256: String(input.documentSha256 || '').trim(),
    signedAt: input.signedAt || new Date().toISOString(),
    ...result,
    validatedAt: new Date().toISOString(),
    validatedBy: actor.id,
  };

  const cert = issueCertificate(state, 'EDQS1', {
    validationId: record.id,
    rpId: record.rpId,
    qtspId: record.qtspId,
    memberState: record.memberState,
    documentSha256: record.documentSha256,
    signatureFormat: record.signatureFormat,
    signatureLevel: record.signatureLevel,
    etsiStatus: record.etsiStatus,
    legalEquivalence: record.legalEquivalence,
    valid: record.valid,
    errors: record.errors,
  });
  record.certificate = cert.certificate;
  record.kid = cert.kid;

  if (!Array.isArray(state.qesValidations)) state.qesValidations = [];
  state.qesValidations.push(record);
  appendAudit(state, 'QES_SIGNATURE_VALIDATED', actor, {
    validationId: record.id,
    qtspId: record.qtspId,
    etsiStatus: record.etsiStatus,
    valid: record.valid,
  });
  return record;
}

function reportIncident(state, input, actor) {
  assertNotFrozen(state);
  const memberState = String(input.memberState || 'DE').trim().toUpperCase();
  assertMemberStateAccess(actor, memberState);

  const detectedAt = input.detectedAt || new Date().toISOString();
  const notifiedAt = input.notifiedAt || null;
  const sla = evaluateIncidentSla({ detectedAt, notifiedAt });

  const incident = {
    id: generateId('inc'),
    rpId: input.rpId || null,
    qtspId: input.qtspId || null,
    memberState,
    title: String(input.title || 'EUDI Wallet / Trust Service Security Incident').trim(),
    severity: String(input.severity || 'HIGH').trim().toUpperCase(),
    category: String(input.category || 'WALLET_UNIT_COMPROMISE').trim().toUpperCase(),
    affectedWalletUnits: Number(input.affectedWalletUnits || 0),
    detectedAt,
    notifiedAt,
    supervisoryAuthority: String(input.supervisoryAuthority || `${memberState} eIDAS Supervisory Body`).trim(),
    sla,
    status: 'OPEN',
    closureCertificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  if (!Array.isArray(state.incidents)) state.incidents = [];
  state.incidents.push(incident);
  appendAudit(state, 'EIDAS_INCIDENT_REPORTED', actor, {
    incidentId: incident.id,
    memberState,
    severity: incident.severity,
    slaStatus: sla.status,
  });
  return incident;
}

function closeIncident(state, incidentId, input, actor) {
  assertNotFrozen(state);
  const inc = (state.incidents || []).find((i) => i.id === incidentId);
  if (!inc) {
    const err = new Error(`Incident ${incidentId} not found`);
    err.status = 404;
    err.code = 'INCIDENT_NOT_FOUND';
    throw err;
  }
  assertMemberStateAccess(actor, inc.memberState);
  if (inc.createdBy === actor.id) {
    const err = new Error('Dual-Control SoD violation: incident reporter cannot self-close Art. 19a/5c incident');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  inc.notifiedAt = input.notifiedAt || inc.notifiedAt || new Date().toISOString();
  inc.sla = evaluateIncidentSla({ detectedAt: inc.detectedAt, notifiedAt: inc.notifiedAt });
  inc.status = 'CLOSED';
  inc.remediationSummary = String(input.remediationSummary || 'Containment & revocation verified').trim();
  inc.closedAt = new Date().toISOString();
  inc.closedBy = actor.id;

  const cert = issueCertificate(state, 'EDIN1', {
    incidentId: inc.id,
    rpId: inc.rpId,
    qtspId: inc.qtspId,
    memberState: inc.memberState,
    severity: inc.severity,
    slaCompliant: inc.sla.compliant,
    slaStatus: inc.sla.status,
    closedBy: actor.id,
  });
  inc.closureCertificate = cert.certificate;
  inc.kid = cert.kid;
  appendAudit(state, 'EIDAS_INCIDENT_CLOSED', actor, {
    incidentId: inc.id,
    slaCompliant: inc.sla.compliant,
    kid: cert.kid,
  });
  return inc;
}

function requestWaiver(state, input, actor) {
  assertNotFrozen(state);
  const waiverType = String(input.waiverType || '').trim().toUpperCase();
  if (NON_WAIVABLE_PROHIBITIONS.has(waiverType)) {
    const err = new Error(`EU eIDAS 2.0 statutory prohibition "${waiverType}" is strictly non-waivable`);
    err.status = 403;
    err.code = 'STATUTORY_PROHIBITION_NON_WAIVABLE';
    throw err;
  }
  if (!ALLOWED_WAIVER_TYPES.has(waiverType)) {
    const err = new Error(`Unknown waiver type "${waiverType}"`);
    err.status = 400;
    err.code = 'INVALID_WAIVER_TYPE';
    throw err;
  }
  const rp = (state.relyingParties || []).find((r) => r.id === input.rpId);
  if (!rp) {
    const err = new Error(`Relying Party ${input.rpId} not found`);
    err.status = 404;
    err.code = 'RP_NOT_FOUND';
    throw err;
  }
  assertMemberStateAccess(actor, rp.memberState);

  const days = Math.min(90, Math.max(1, Number(input.durationDays || 30)));
  const waiver = {
    id: generateId('wav'),
    rpId: rp.id,
    memberState: rp.memberState,
    waiverType,
    justification: String(input.justification || '').trim() || 'Time-boxed eIDAS 2.0 transition window',
    durationDays: days,
    expiresAt: new Date(Date.now() + days * 86_400_000).toISOString(),
    status: 'PENDING',
    requestedAt: new Date().toISOString(),
    requestedBy: actor.id,
    approvedAt: null,
    approvedBy: null,
    certificate: null,
  };
  if (!Array.isArray(state.waivers)) state.waivers = [];
  state.waivers.push(waiver);
  appendAudit(state, 'WAIVER_REQUESTED', actor, { waiverId: waiver.id, rpId: rp.id, waiverType });
  return waiver;
}

function approveWaiver(state, waiverId, actor) {
  assertNotFrozen(state);
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver ${waiverId} not found`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  assertMemberStateAccess(actor, waiver.memberState);
  if (waiver.requestedBy === actor.id) {
    const err = new Error('Dual-Control SoD violation: waiver requester cannot self-approve');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  const cert = issueCertificate(state, 'EDWA1', {
    waiverId: waiver.id,
    rpId: waiver.rpId,
    memberState: waiver.memberState,
    waiverType: waiver.waiverType,
    expiresAt: waiver.expiresAt,
    approvedBy: actor.id,
  });
  waiver.status = 'APPROVED';
  waiver.approvedAt = cert.payload.issuedAt;
  waiver.approvedBy = actor.id;
  waiver.certificate = cert.certificate;
  waiver.kid = cert.kid;
  appendAudit(state, 'WAIVER_APPROVED', actor, { waiverId: waiver.id, rpId: waiver.rpId, kid: cert.kid });
  return waiver;
}

function setSupervisoryFreeze(state, freeze, reason, actor) {
  if (!state.governance) state.governance = {};
  state.governance.supervisoryFreeze = Boolean(freeze);
  state.governance.freezeReason = freeze ? String(reason || 'National Supervisory Body / EU Commission EUDI Freeze') : null;
  state.governance.freezeUpdatedAt = new Date().toISOString();
  state.governance.freezeUpdatedBy = actor.id;
  appendAudit(state, freeze ? 'SUPERVISORY_FREEZE_ENABLED' : 'SUPERVISORY_FREEZE_LIFTED', actor, {
    supervisoryFreeze: state.governance.supervisoryFreeze,
    freezeReason: state.governance.freezeReason,
  });
  return state.governance;
}

function evaluateRpGate(state, rpId) {
  const rp = (state.relyingParties || []).find((r) => r.id === rpId);
  if (!rp) {
    const err = new Error(`Relying Party ${rpId} not found`);
    err.status = 404;
    err.code = 'RP_NOT_FOUND';
    throw err;
  }
  const blockers = [];
  const warnings = [];
  const frozen = Boolean(state.governance && state.governance.supervisoryFreeze);
  if (frozen) {
    blockers.push({ code: 'SUPERVISORY_FREEZE_ACTIVE', article: 'Art. 5c / Art. 17', message: state.governance.freezeReason || 'Supervisory Freeze Active' });
  }
  if (rp.registrationStatus !== 'CERTIFIED') {
    blockers.push({ code: 'ART5B_RP_NOT_CERTIFIED', article: 'Art. 5b(1)', message: 'Relying Party Art. 5b registration lacks Dual-Control EDRP1 certification' });
  }
  if (!rp.purposeLint || !rp.purposeLint.compliant) {
    for (const v of (rp.purposeLint && rp.purposeLint.violations) || []) {
      blockers.push({ code: v.code, article: v.article, message: v.message });
    }
  }
  // Check linked QTSPs in EU LOTL
  const linkedQtsps = (rp.linkedQtspIds || []).map((id) => (state.qtsps || []).find((q) => q.id === id)).filter(Boolean);
  for (const qtsp of linkedQtsps) {
    const qEval = evaluateQtspStatus(qtsp);
    if (!qEval.compliant) {
      const hasCabWaiver = qEval.issues.every((iss) => iss === 'ART20_CAB_AUDIT_EXPIRED') &&
        (state.waivers || []).some((w) => w.rpId === rp.id && w.waiverType === 'CAB_AUDIT_RENEWAL_GRACE_30D' && w.status === 'APPROVED' && Date.parse(w.expiresAt) > Date.now());
      if (hasCabWaiver) {
        warnings.push({ code: 'QTSP_CAB_WAIVER_ACTIVE', qtspId: qtsp.id, message: `QTSP ${qtsp.name} operating under approved 30d CAB renewal waiver` });
      } else {
        blockers.push({
          code: 'LINKED_QTSP_NON_COMPLIANT',
          article: 'Art. 20 / Art. 22 EU LOTL',
          qtspId: qtsp.id,
          message: `Linked QTSP ${qtsp.name} failed EU LOTL checks: ${qEval.issues.join(', ')}`,
        });
      }
    }
  }

  // Open overdue Art. 19a / 5c 24h incidents
  const openIncidents = (state.incidents || []).filter((i) => i.rpId === rp.id && i.status === 'OPEN');
  for (const inc of openIncidents) {
    const liveSla = evaluateIncidentSla({ detectedAt: inc.detectedAt, notifiedAt: inc.notifiedAt });
    if (liveSla.breached) {
      blockers.push({
        code: 'ART19A_24H_INCIDENT_BREACH',
        article: 'Art. 19a(1) / Art. 5c',
        incidentId: inc.id,
        message: `Open incident ${inc.id} breached 24h supervisory notification SLA (${liveSla.elapsedHours}h)`,
      });
    }
  }

  // Recent failed selective-disclosure verification with excessive attributes
  const rpVerifs = (state.verifications || []).filter((v) => v.rpId === rp.id);
  const excessiveVerifs = rpVerifs.filter((v) => Array.isArray(v.excessiveAttributes) && v.excessiveAttributes.length > 0);
  if (excessiveVerifs.length > 0) {
    warnings.push({
      code: 'HISTORICAL_EXCESSIVE_DISCLOSURE_BLOCKED',
      count: excessiveVerifs.length,
      message: `${excessiveVerifs.length} wallet presentation(s) attempted excess attribute extraction and were rejected`,
    });
  }

  const decision = blockers.length === 0 ? 'PASS' : 'BLOCKED';
  return {
    rpId: rp.id,
    eudiRpId: rp.eudiRpId,
    name: rp.name,
    memberState: rp.memberState,
    sector: rp.sector,
    mandatoryAcceptance: rp.mandatoryAcceptance,
    decision,
    supervisoryFreeze: frozen,
    blockerCount: blockers.length,
    blockers,
    warnings,
    evaluatedAt: new Date().toISOString(),
  };
}

function runPostureRadar(state, actor, options = {}) {
  const nowMs = Date.now();
  const force = Boolean(options.force);
  if (!state.radarRuns) state.radarRuns = [];
  const lastRun = state.radarRuns[state.radarRuns.length - 1];
  if (!force && lastRun && nowMs - Date.parse(lastRun.ranAt) < RADAR_COOLDOWN_MS) {
    const retryAfterSec = Math.ceil((RADAR_COOLDOWN_MS - (nowMs - Date.parse(lastRun.ranAt))) / 1000);
    const err = new Error(`24h posture radar cooldown active. Retry in ${retryAfterSec}s`);
    err.status = 429;
    err.code = 'RADAR_COOLDOWN_ACTIVE';
    err.retryAfterSec = retryAfterSec;
    throw err;
  }

  const rps = state.relyingParties || [];
  const gates = rps.map((r) => evaluateRpGate(state, r.id));
  const passingRps = gates.filter((g) => g.decision === 'PASS').length;
  const totalRps = rps.length;
  const postureScoreBps = computeBps(passingRps, Math.max(totalRps, 1));

  const qtsps = state.qtsps || [];
  const compliantQtsps = qtsps.filter((q) => evaluateQtspStatus(q, nowMs).compliant).length;

  const verifs = state.verifications || [];
  const validVerifs = verifs.filter((v) => v.valid).length;
  const verificationPassBps = verifs.length > 0 ? computeBps(validVerifs, verifs.length) : 10000;

  const qesList = state.qesValidations || [];
  const validQes = qesList.filter((q) => q.valid).length;

  const summary = {
    id: generateId('rad'),
    ranAt: new Date(nowMs).toISOString(),
    ranBy: actor.id,
    totalRps,
    passingRps,
    blockedRps: totalRps - passingRps,
    postureScoreBps,
    postureScorePct: Number((postureScoreBps / 100).toFixed(2)),
    totalQtsps: qtsps.length,
    compliantQtsps,
    totalVerifications: verifs.length,
    validVerifications: validVerifs,
    verificationPassPct: Number((verificationPassBps / 100).toFixed(2)),
    totalQesValidations: qesList.length,
    validQesValidations: validQes,
    supervisoryFreeze: Boolean(state.governance && state.governance.supervisoryFreeze),
  };

  const cert = issueCertificate(state, 'EDPR1', summary);
  summary.certificate = cert.certificate;
  summary.kid = cert.kid;
  state.radarRuns.push(summary);
  appendAudit(state, 'POSTURE_RADAR_COMPLETED', actor, {
    radarId: summary.id,
    passingRps,
    totalRps,
    postureScorePct: summary.postureScorePct,
    kid: cert.kid,
  });
  return summary;
}

// Zero-Leakage Salted-Scrypt PIN-Gated External Portal
const PORTAL_ROLES = new Set(['SUPERVISORY_BODY', 'QTSP_CONFORMITY_CAB', 'RELYING_PARTY_PARTNER']);

function createPortalInvite(state, input, actor) {
  const rp = (state.relyingParties || []).find((r) => r.id === input.rpId);
  if (!rp) {
    const err = new Error(`Relying Party ${input.rpId} not found`);
    err.status = 404;
    err.code = 'RP_NOT_FOUND';
    throw err;
  }
  assertMemberStateAccess(actor, rp.memberState);
  const portalRole = String(input.portalRole || 'SUPERVISORY_BODY').trim().toUpperCase();
  if (!PORTAL_ROLES.has(portalRole)) {
    const err = new Error(`Invalid external portal role: ${portalRole}`);
    err.status = 400;
    err.code = 'INVALID_PORTAL_ROLE';
    throw err;
  }
  const pin = String(input.pin || '').trim();
  if (pin.length < 6) {
    const err = new Error('Portal access PIN must be at least 6 characters');
    err.status = 400;
    err.code = 'WEAK_PORTAL_PIN';
    throw err;
  }
  const invite = {
    id: generateId('inv'),
    rpId: rp.id,
    memberState: rp.memberState,
    portalRole,
    recipientName: String(input.recipientName || 'National eIDAS Supervisory Body').trim(),
    recipientEmail: String(input.recipientEmail || 'supervision@eidas-authority.eu').trim(),
    pinHash: hashPin(pin),
    status: 'ACTIVE',
    notes: [],
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  if (!Array.isArray(state.portalInvites)) state.portalInvites = [];
  state.portalInvites.push(invite);
  appendAudit(state, 'PORTAL_INVITE_CREATED', actor, {
    inviteId: invite.id,
    rpId: rp.id,
    portalRole,
    memberState: rp.memberState,
  });
  return {
    id: invite.id,
    rpId: invite.rpId,
    memberState: invite.memberState,
    portalRole: invite.portalRole,
    recipientName: invite.recipientName,
    recipientEmail: invite.recipientEmail,
    status: invite.status,
    createdAt: invite.createdAt,
  };
}

function authenticatePortalInvite(state, inviteId, pin) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite || invite.status !== 'ACTIVE') {
    const err = new Error('Invalid or revoked portal invite');
    err.status = 401;
    err.code = 'INVALID_PORTAL_CREDENTIALS';
    throw err;
  }
  if (!verifyPin(pin, invite.pinHash)) {
    const err = new Error('Invalid portal PIN');
    err.status = 401;
    err.code = 'INVALID_PORTAL_CREDENTIALS';
    throw err;
  }
  const issued = issuePortalToken(state, {
    inviteId: invite.id,
    rpId: invite.rpId,
    memberState: invite.memberState,
    portalRole: invite.portalRole,
    recipientName: invite.recipientName,
  });
  appendAudit(state, 'PORTAL_SESSION_ISSUED', { id: invite.id, role: invite.portalRole, memberStateScope: invite.memberState }, {
    inviteId: invite.id,
    jti: issued.jti,
  });
  return {
    token: issued.token,
    jti: issued.jti,
    inviteId: invite.id,
    rpId: invite.rpId,
    portalRole: invite.portalRole,
    recipientName: invite.recipientName,
  };
}

function revokePortalTokenOrInvite(state, { inviteId, jti }, actor) {
  const sec = ensureSigningKeys(state);
  let revokedInvite = null;
  if (inviteId) {
    const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
    if (!invite) {
      const err = new Error(`Portal invite ${inviteId} not found`);
      err.status = 404;
      err.code = 'PORTAL_INVITE_NOT_FOUND';
      throw err;
    }
    assertMemberStateAccess(actor, invite.memberState);
    invite.status = 'REVOKED';
    invite.revokedAt = new Date().toISOString();
    invite.revokedBy = actor.id;
    revokedInvite = invite.id;
  }
  if (jti && !sec.revokedPortalJtis.includes(jti)) {
    sec.revokedPortalJtis.push(jti);
  }
  appendAudit(state, 'PORTAL_ACCESS_REVOKED', actor, { inviteId: revokedInvite, jti: jti || null });
  return { ok: true, revokedInviteId: revokedInvite, revokedJti: jti || null };
}

function getPortalWorkspace(state, portalPayload, requestedRpId = null) {
  if (requestedRpId && requestedRpId !== portalPayload.rpId) {
    const err = new Error(`Cross-RP portal access denied for ${requestedRpId}`);
    err.status = 403;
    err.code = 'PORTAL_CROSS_RP_FORBIDDEN';
    throw err;
  }
  const rp = (state.relyingParties || []).find((r) => r.id === portalPayload.rpId);
  if (!rp) {
    const err = new Error('Scoped Relying Party not found');
    err.status = 404;
    err.code = 'RP_NOT_FOUND';
    throw err;
  }
  const invite = (state.portalInvites || []).find((i) => i.id === portalPayload.inviteId);
  const gate = evaluateRpGate(state, rp.id);
  const linkedQtsps = (state.qtsps || [])
    .filter((q) => (rp.linkedQtspIds || []).includes(q.id))
    .map((q) => ({
      id: q.id,
      name: q.name,
      lei: q.lei,
      memberState: q.memberState,
      serviceType: q.serviceType,
      qualifiedStatus: q.qualifiedStatus,
      cabAuditExpiresAt: q.cabAuditExpiresAt,
      compliant: evaluateQtspStatus(q).compliant,
    }));
  const verifications = (state.verifications || [])
    .filter((v) => v.rpId === rp.id)
    .map((v) => ({
      id: v.id,
      format: v.format,
      valid: v.valid,
      loa: v.loa,
      disclosedClaimNames: v.disclosedClaimNames,
      holderBindingVerified: v.holderBindingVerified,
      verifiedAt: v.verifiedAt,
      certificate: v.certificate,
    }));
  const qesValidations = (state.qesValidations || [])
    .filter((q) => q.rpId === rp.id)
    .map((q) => ({
      id: q.id,
      documentName: q.documentName,
      signatureFormat: q.signatureFormat,
      signatureLevel: q.signatureLevel,
      etsiStatus: q.etsiStatus,
      legalEquivalence: q.legalEquivalence,
      validatedAt: q.validatedAt,
      certificate: q.certificate,
    }));

  // Zero-leakage response: never exposes apiKeys, vault KEKs/ciphertexts, webhook secrets, or other RPs
  return {
    portalRole: portalPayload.portalRole,
    recipientName: portalPayload.recipientName,
    relyingParty: {
      id: rp.id,
      name: rp.name,
      eudiRpId: rp.eudiRpId,
      lei: rp.lei,
      memberState: rp.memberState,
      sector: rp.sector,
      mandatoryAcceptance: rp.mandatoryAcceptance,
      mandatoryDeadline: rp.mandatoryDeadline,
      purpose: rp.purpose,
      requestedAttributes: rp.requestedAttributes,
      unlinkabilityMode: rp.unlinkabilityMode,
      registrationStatus: rp.registrationStatus,
      certification: rp.certification,
    },
    gate,
    linkedQtsps,
    verifications,
    qesValidations,
    notes: (invite && invite.notes) || [],
  };
}

function addPortalNote(state, portalPayload, message) {
  const invite = (state.portalInvites || []).find((i) => i.id === portalPayload.inviteId);
  if (!invite) {
    const err = new Error('Portal invite not found');
    err.status = 404;
    err.code = 'PORTAL_INVITE_NOT_FOUND';
    throw err;
  }
  const text = String(message || '').trim();
  if (!text) {
    const err = new Error('Note message is required');
    err.status = 400;
    err.code = 'EMPTY_NOTE';
    throw err;
  }
  const note = {
    id: generateId('nte'),
    author: portalPayload.recipientName,
    portalRole: portalPayload.portalRole,
    message: text.slice(0, 1000),
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(invite.notes)) invite.notes = [];
  invite.notes.push(note);
  appendAudit(state, 'PORTAL_RFI_NOTE_ADDED', { id: invite.id, role: portalPayload.portalRole, memberStateScope: invite.memberState }, {
    inviteId: invite.id,
    noteId: note.id,
  });
  return note;
}

function getOverview(state, actor) {
  const rps = (state.relyingParties || []).filter((r) => canAccessMemberState(actor, r.memberState));
  const gates = rps.map((r) => evaluateRpGate(state, r.id));
  const passingRps = gates.filter((g) => g.decision === 'PASS').length;
  const qtsps = (state.qtsps || []).filter((q) => canAccessMemberState(actor, q.memberState));
  const compliantQtsps = qtsps.filter((q) => evaluateQtspStatus(q).compliant).length;
  const verifs = (state.verifications || []).filter((v) => canAccessMemberState(actor, v.memberState));
  const validVerifs = verifs.filter((v) => v.valid).length;
  const qesList = (state.qesValidations || []).filter((q) => canAccessMemberState(actor, q.memberState));
  const validQes = qesList.filter((q) => q.valid).length;
  const incidents = (state.incidents || []).filter((i) => canAccessMemberState(actor, i.memberState));
  const openIncidents = incidents.filter((i) => i.status === 'OPEN').length;
  const postureScoreBps = computeBps(passingRps, Math.max(rps.length, 1));
  const verificationPassBps = verifs.length > 0 ? computeBps(validVerifs, verifs.length) : 10000;
  const latestRadar = (state.radarRuns || [])[state.radarRuns.length - 1] || null;

  return {
    product: 'eIDASForge',
    regulation: 'EU eIDAS 2.0 (Regulation EU 2024/1183)',
    memberStateScope: actor.memberStateScope || 'ALL',
    supervisoryFreeze: Boolean(state.governance && state.governance.supervisoryFreeze),
    freezeReason: (state.governance && state.governance.freezeReason) || null,
    totalRps: rps.length,
    passingRps,
    blockedRps: rps.length - passingRps,
    postureScorePct: Number((postureScoreBps / 100).toFixed(2)),
    totalQtsps: qtsps.length,
    compliantQtsps,
    totalVerifications: verifs.length,
    validVerifications: validVerifs,
    verificationPassPct: Number((verificationPassBps / 100).toFixed(2)),
    totalQesValidations: qesList.length,
    validQesValidations: validQes,
    openIncidents,
    vaultDocuments: ((state.vault && state.vault.documents) || []).filter((d) => canAccessMemberState(actor, d.memberState)).length,
    latestRadarAt: latestRadar ? latestRadar.ranAt : null,
    gates,
  };
}

function getPublicPosture(state) {
  const rps = state.relyingParties || [];
  const gates = rps.map((r) => evaluateRpGate(state, r.id));
  const passingRps = gates.filter((g) => g.decision === 'PASS').length;
  const qtsps = state.qtsps || [];
  const compliantQtsps = qtsps.filter((q) => evaluateQtspStatus(q).compliant).length;
  const verifs = state.verifications || [];
  const validVerifs = verifs.filter((v) => v.valid).length;
  const postureScoreBps = computeBps(passingRps, Math.max(rps.length, 1));
  const verificationPassBps = verifs.length > 0 ? computeBps(validVerifs, verifs.length) : 10000;
  const latestRadar = (state.radarRuns || [])[state.radarRuns.length - 1] || null;

  return {
    product: 'eIDASForge',
    regulation: 'EU eIDAS 2.0 (EU 2024/1183)',
    totalRps: rps.length,
    passingRps,
    postureScorePct: Number((postureScoreBps / 100).toFixed(2)),
    compliantQtsps,
    totalQtsps: qtsps.length,
    verificationPassPct: Number((verificationPassBps / 100).toFixed(2)),
    supervisoryFreeze: Boolean(state.governance && state.governance.supervisoryFreeze),
    latestRadarAt: latestRadar ? latestRadar.ranAt : null,
  };
}

module.exports = {
  RADAR_COOLDOWN_MS,
  PORTAL_ROLES,
  assertMemberStateAccess,
  registerRelyingParty,
  updateRelyingPartyPolicy,
  certifyRelyingParty,
  registerQtsp,
  updateQtspStatus,
  certifyQtspLotl,
  verifyWalletPresentation,
  recordQesValidation,
  reportIncident,
  closeIncident,
  requestWaiver,
  approveWaiver,
  setSupervisoryFreeze,
  evaluateRpGate,
  runPostureRadar,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalTokenOrInvite,
  getPortalWorkspace,
  addPortalNote,
  getOverview,
  getPublicPosture,
};
