'use strict';

const {
  randomId,
  sha256Hex,
  stableStringify,
  actorLabel,
  signCertificate,
  hashPin,
  verifyPin,
  signPortalToken,
  verifyPortalToken,
  scrubSecrets,
  appendAudit,
} = require('./security');
const { checkEmbargoedCountry } = require('./watchlist-engine');
const { evaluateEntityFiftyPercentRule } = require('./ownership-engine');

function getActiveWaiversForAccount(state, accountId) {
  const now = Date.now();
  return state.waivers.filter(
    (w) =>
      w.status === 'APPROVED' &&
      (!w.expiresAt || new Date(w.expiresAt).getTime() > now) &&
      (w.accountId === accountId || w.scope === 'workspace')
  );
}

function evaluateComplianceGate(state, opts = {}, actor = 'system') {
  const blockers = [];
  const warnings = [];
  const accountId = opts.accountId ? String(opts.accountId).trim() : null;

  if (state.freeze && state.freeze.active) {
    blockers.push({
      code: 'GLOBAL_COMPLIANCE_FREEZE',
      severity: 'critical',
      message: `Global Export & Sanctions Freeze active: ${state.freeze.reason || 'Regulatory hold'}`,
    });
  }

  const targetAccounts = accountId
    ? state.accounts.filter((a) => a.id === accountId)
    : state.accounts;

  if (accountId && targetAccounts.length === 0) {
    const err = new Error(`Account not found: ${accountId}`);
    err.status = 404;
    err.code = 'ACCOUNT_NOT_FOUND';
    throw err;
  }

  for (const acc of targetAccounts) {
    const waivers = getActiveWaiversForAccount(state, acc.id);
    const hasSpecificLicense = waivers.some((w) => w.waiverType === 'OFAC_BIS_SPECIFIC_LICENSE');
    const hasEscalationWaiver = waivers.some((w) => w.waiverType === 'COMPLIANCE_ESCALATION_WAIVER');

    // 1. Comprehensive Embargo Check
    const embargo = checkEmbargoedCountry(acc.country) || checkEmbargoedCountry(acc.ipCountry);
    if (embargo && !hasSpecificLicense) {
      blockers.push({
        code: 'EMBARGOED_TERRITORY_ACCOUNT',
        severity: 'critical',
        accountId: acc.id,
        message: `Account "${acc.legalName}" located in or accessing from embargoed territory ${embargo.code} (${embargo.regime}).`,
      });
    }

    // 2. OFAC 50% Rule UBO Check
    if (acc.uboEntityId) {
      const ent = state.uboEntities.find((e) => e.id === acc.uboEntityId);
      if (ent) {
        const ubo = evaluateEntityFiftyPercentRule(state, acc.uboEntityId);
        if (ubo.isBlocked && !hasSpecificLicense) {
          blockers.push({
            code: 'OFAC_50_PERCENT_RULE_BLOCKED',
            severity: 'critical',
            accountId: acc.id,
            message: `Account "${acc.legalName}" blocked under OFAC 50% Rule (${ubo.effectiveBlockedPct}% aggregate sanctioned ownership).`,
          });
        } else if (ubo.highRiskWarning) {
          warnings.push({
            code: 'UBO_HIGH_RISK_OWNERSHIP',
            accountId: acc.id,
            message: `Account "${acc.legalName}" has ${ubo.effectiveBlockedPct}% sanctioned ownership (25%-49.99% enhanced due diligence tier).`,
          });
        }
      }
    }

    // 3. Confirmed True Match / Open Screening Hits
    const accHits = state.hits.filter((h) => h.accountId === acc.id);
    const confirmed = accHits.filter((h) => h.status === 'TRUE_MATCH_BLOCKED');
    if (confirmed.length > 0 && !hasSpecificLicense) {
      blockers.push({
        code: 'CONFIRMED_SANCTIONS_MATCH',
        severity: 'critical',
        accountId: acc.id,
        message: `Account "${acc.legalName}" has ${confirmed.length} confirmed true sanctions match(es).`,
      });
    }

    const unresolved = accHits.filter((h) => h.status === 'OPEN' || h.status === 'PENDING_APPROVAL');
    if (unresolved.length > 0 && !hasEscalationWaiver && !hasSpecificLicense) {
      blockers.push({
        code: 'UNRESOLVED_SCREENING_HIT',
        severity: 'high',
        accountId: acc.id,
        message: `Account "${acc.legalName}" has ${unresolved.length} unresolved sanctions hit(s) pending compliance review.`,
      });
    }

    // 4. Stale / Unscreened Account Guard
    if (acc.screeningStatus === 'UNSCREENED' && !hasEscalationWaiver) {
      blockers.push({
        code: 'ACCOUNT_UNSCREENED',
        severity: 'high',
        accountId: acc.id,
        message: `Account "${acc.legalName}" has never been screened against active sanctions watchlists.`,
      });
    } else if (
      acc.lastListVersionSha256 &&
      state.watchlistMeta &&
      acc.lastListVersionSha256 !== state.watchlistMeta.listVersionSha256
    ) {
      warnings.push({
        code: 'STALE_WATCHLIST_SCREENING',
        accountId: acc.id,
        message: `Account "${acc.legalName}" was screened on an older watchlist version; delta rescreen recommended.`,
      });
    }
  }

  // 5. Require at least one classified software product when evaluating workspace readiness
  if (!accountId && state.exportProducts.length === 0) {
    blockers.push({
      code: 'NO_ECCN_CLASSIFICATION',
      severity: 'high',
      message: 'No software products have been classified for BIS EAR/ECCN export control.',
    });
  }

  const decision = blockers.length === 0 ? 'ALLOW' : 'BLOCK';
  const httpStatus = state.freeze && state.freeze.active ? 423 : decision === 'ALLOW' ? 200 : 409;
  const result = {
    decision,
    httpStatus,
    code: state.freeze && state.freeze.active
      ? 'GLOBAL_FREEZE_ACTIVE'
      : decision === 'ALLOW'
        ? 'SANCTIONS_GATE_CLEARED'
        : 'SANCTIONS_GATE_BLOCKED',
    accountId,
    evaluatedAccounts: targetAccounts.length,
    listVersionSha256: state.watchlistMeta ? state.watchlistMeta.listVersionSha256 : null,
    freezeActive: Boolean(state.freeze && state.freeze.active),
    blockers,
    warnings,
    evaluatedAt: new Date().toISOString(),
  };

  appendAudit(state, {
    actor,
    action: 'COMPLIANCE_GATE_EVALUATED',
    resourceType: 'compliance_gate',
    resourceId: accountId || 'workspace',
    details: { decision, blockerCount: blockers.length, warningCount: warnings.length },
  });

  return result;
}

function requestWaiver(state, input, actor) {
  const waiverType = String(input.waiverType || 'COMPLIANCE_ESCALATION_WAIVER').trim().toUpperCase();
  if (waiverType !== 'OFAC_BIS_SPECIFIC_LICENSE' && waiverType !== 'COMPLIANCE_ESCALATION_WAIVER') {
    const err = new Error('waiverType must be OFAC_BIS_SPECIFIC_LICENSE or COMPLIANCE_ESCALATION_WAIVER.');
    err.status = 400;
    err.code = 'INVALID_WAIVER_TYPE';
    throw err;
  }
  const justification = String(input.justification || '').trim();
  if (justification.length < 12) {
    const err = new Error('Waiver requires legal justification (min 12 chars).');
    err.status = 400;
    err.code = 'JUSTIFICATION_REQUIRED';
    throw err;
  }

  const accountId = input.accountId ? String(input.accountId).trim() : null;
  const scope = accountId ? 'account' : 'workspace';
  const ttlDays = Math.min(365, Math.max(1, Number(input.ttlDays || 30)));
  const expiresAt = new Date(Date.now() + ttlDays * 86400 * 1000).toISOString();

  const waiver = {
    id: randomId('wav', 5),
    waiverType,
    scope,
    accountId,
    licenseNumber: input.licenseNumber ? String(input.licenseNumber).trim() : null,
    justification: scrubSecrets(justification),
    listVersionSha256: state.watchlistMeta ? state.watchlistMeta.listVersionSha256 : null,
    subjectSha256: sha256Hex(stableStringify({ waiverType, scope, accountId, licenseNumber: input.licenseNumber || null })),
    status: 'PENDING_APPROVAL',
    requestedBy: actorLabel(actor),
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    expiresAt,
    certificateId: null,
    certificate: null,
  };

  state.waivers.push(waiver);
  appendAudit(state, {
    actor,
    action: 'COMPLIANCE_WAIVER_REQUESTED',
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { waiverType, accountId, licenseNumber: waiver.licenseNumber, expiresAt },
  });
  return waiver;
}

function approveWaiver(state, waiverId, input, actor) {
  const waiver = state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver not found: ${waiverId}`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'PENDING_APPROVAL') {
    const err = new Error(`Waiver is already in state: ${waiver.status}`);
    err.status = 409;
    err.code = 'WAIVER_NOT_PENDING';
    throw err;
  }

  const approver = actorLabel(actor);
  if (waiver.requestedBy === approver) {
    const err = new Error('Strict Separation of Duties: requester cannot self-approve compliance waiver.');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  waiver.status = 'APPROVED';
  waiver.approvedBy = approver;
  waiver.approvalNotes = scrubSecrets(String(input.notes || 'Approved under Dual-Control SoD'));
  waiver.approvedAt = new Date().toISOString();

  const cert = signCertificate(state, 'SFWA1', {
    waiverId: waiver.id,
    waiverType: waiver.waiverType,
    accountId: waiver.accountId,
    licenseNumber: waiver.licenseNumber,
    subjectSha256: waiver.subjectSha256,
    listVersionSha256: waiver.listVersionSha256,
    requestedBy: waiver.requestedBy,
    approvedBy: approver,
    expiresAt: waiver.expiresAt,
  });
  waiver.certificateId = cert.certId;
  waiver.certificate = cert;
  state.certificates[cert.certId] = cert;

  appendAudit(state, {
    actor,
    action: 'COMPLIANCE_WAIVER_APPROVED',
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { waiverType: waiver.waiverType, approvedBy: approver, certId: cert.certId },
  });
  return waiver;
}

function setGlobalFreeze(state, active, reason, actor) {
  state.freeze = {
    active: Boolean(active),
    reason: active ? scrubSecrets(String(reason || 'Emergency OFAC/BIS Regulatory Hold')) : null,
    updatedAt: new Date().toISOString(),
    updatedBy: actorLabel(actor),
  };
  appendAudit(state, {
    actor,
    action: state.freeze.active ? 'GLOBAL_COMPLIANCE_FREEZE_ENABLED' : 'GLOBAL_COMPLIANCE_FREEZE_LIFTED',
    resourceType: 'workspace_freeze',
    resourceId: 'global',
    details: { active: state.freeze.active, reason: state.freeze.reason },
  });
  return state.freeze;
}

function createAuditorPortal(state, input, actor) {
  const slug = String(input.slug || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, '-');
  const pin = String(input.pin || '').trim();
  if (!slug || slug.length < 3 || pin.length < 6) {
    const err = new Error('Auditor portal requires slug (min 3 chars) and PIN (min 6 chars).');
    err.status = 400;
    err.code = 'PORTAL_INVALID_INPUT';
    throw err;
  }
  if (state.portals.some((p) => p.slug === slug)) {
    const err = new Error(`Portal slug already exists: ${slug}`);
    err.status = 409;
    err.code = 'PORTAL_SLUG_EXISTS';
    throw err;
  }

  const portal = {
    id: randomId('prt', 5),
    slug,
    title: String(input.title || 'Bank & Enterprise Export Compliance Audit Room').trim(),
    auditorOrg: String(input.auditorOrg || 'External Banking / Enterprise Procurement Auditor').trim(),
    pinHash: hashPin(pin),
    accountIds: Array.isArray(input.accountIds) ? input.accountIds.map(String) : [],
    active: true,
    notes: [],
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
  };
  state.portals.push(portal);
  appendAudit(state, {
    actor,
    action: 'AUDITOR_PORTAL_CREATED',
    resourceType: 'portal',
    resourceId: portal.id,
    details: { slug: portal.slug, auditorOrg: portal.auditorOrg },
  });
  return {
    id: portal.id,
    slug: portal.slug,
    title: portal.title,
    auditorOrg: portal.auditorOrg,
    accountIds: portal.accountIds,
    active: portal.active,
    createdAt: portal.createdAt,
  };
}

function authenticateAuditorPortal(state, slug, pin) {
  const portal = state.portals.find((p) => p.slug === slug && p.active);
  if (!portal) {
    const err = new Error('Auditor portal not found or inactive.');
    err.status = 404;
    err.code = 'PORTAL_NOT_FOUND';
    throw err;
  }
  if (!verifyPin(pin, portal.pinHash)) {
    const err = new Error('Invalid auditor portal PIN.');
    err.status = 401;
    err.code = 'INVALID_PORTAL_PIN';
    throw err;
  }
  const issued = signPortalToken(state, {
    portalId: portal.id,
    slug: portal.slug,
    auditorOrg: portal.auditorOrg,
  });
  appendAudit(state, {
    actor: `portal:${portal.slug}`,
    action: 'AUDITOR_PORTAL_LOGIN',
    resourceType: 'portal',
    resourceId: portal.id,
    details: { jti: issued.jti, auditorOrg: portal.auditorOrg },
  });
  return {
    token: issued.token,
    jti: issued.jti,
    expiresAt: issued.expiresAt,
    portal: {
      id: portal.id,
      slug: portal.slug,
      title: portal.title,
      auditorOrg: portal.auditorOrg,
    },
  };
}

function getZeroLeakagePortalView(state, token) {
  const check = verifyPortalToken(state, token);
  if (!check.ok) {
    const err = new Error(`Portal auth failed: ${check.code}`);
    err.status = check.status;
    err.code = check.code;
    throw err;
  }
  const portal = state.portals.find((p) => p.id === check.payload.portalId && p.active);
  if (!portal) {
    const err = new Error('Auditor portal disabled or not found.');
    err.status = 404;
    err.code = 'PORTAL_NOT_FOUND';
    throw err;
  }

  const scopedAccounts = portal.accountIds.length > 0
    ? state.accounts.filter((a) => portal.accountIds.includes(a.id))
    : state.accounts;

  // ZERO-LEAKAGE SANITIZATION: Never expose contactEmail, internalLegalNotes, vault plaintexts, or API keys
  const sanitizedAccounts = scopedAccounts.map((a) => ({
    id: a.id,
    legalName: a.legalName,
    accountType: a.accountType,
    country: a.country,
    screeningStatus: a.screeningStatus,
    lastScreenedAt: a.lastScreenedAt,
    lastCertificateId: a.lastCertificateId,
  }));

  const products = state.exportProducts.map((p) => ({
    id: p.id,
    name: p.name,
    version: p.version,
    eccn: p.eccn,
    licenseException: p.licenseException,
    certificateId: p.certificateId,
  }));

  const gate = evaluateComplianceGate(state, {}, `portal:${portal.slug}`);

  return {
    portal: {
      id: portal.id,
      slug: portal.slug,
      title: portal.title,
      auditorOrg: portal.auditorOrg,
    },
    workspace: {
      organizationName: state.workspace.organizationName,
      complianceFramework: state.workspace.complianceFramework,
      watchlistMeta: state.watchlistMeta,
      freezeActive: Boolean(state.freeze && state.freeze.active),
    },
    gateSummary: {
      decision: gate.decision,
      blockerCount: gate.blockers.length,
      warningCount: gate.warnings.length,
      evaluatedAt: gate.evaluatedAt,
    },
    accounts: sanitizedAccounts,
    exportProducts: products,
    latestPostureCertId: state.latestPostureCertId || null,
    notes: portal.notes,
  };
}

function addPortalAuditorNote(state, token, noteInput) {
  const check = verifyPortalToken(state, token);
  if (!check.ok) {
    const err = new Error(`Portal auth failed: ${check.code}`);
    err.status = check.status;
    err.code = check.code;
    throw err;
  }
  const portal = state.portals.find((p) => p.id === check.payload.portalId && p.active);
  if (!portal) {
    const err = new Error('Auditor portal not found.');
    err.status = 404;
    err.code = 'PORTAL_NOT_FOUND';
    throw err;
  }
  const message = scrubSecrets(String(noteInput.message || '').trim());
  if (!message) {
    const err = new Error('Auditor note message is required.');
    err.status = 400;
    err.code = 'NOTE_REQUIRED';
    throw err;
  }
  const note = {
    id: randomId('nte', 5),
    author: String(noteInput.author || portal.auditorOrg).trim(),
    message,
    createdAt: new Date().toISOString(),
  };
  portal.notes.push(note);
  appendAudit(state, {
    actor: `portal:${portal.slug}`,
    action: 'AUDITOR_PORTAL_NOTE_ADDED',
    resourceType: 'portal_note',
    resourceId: note.id,
    details: { slug: portal.slug, author: note.author, message },
  });
  return note;
}

function revokePortalJti(state, jti, actor) {
  const cleanJti = String(jti || '').trim();
  if (!cleanJti) {
    const err = new Error('jti is required to revoke portal token.');
    err.status = 400;
    err.code = 'JTI_REQUIRED';
    throw err;
  }
  state.revokedJtis[cleanJti] = {
    revokedAt: new Date().toISOString(),
    revokedBy: actorLabel(actor),
  };
  appendAudit(state, {
    actor,
    action: 'AUDITOR_PORTAL_TOKEN_REVOKED',
    resourceType: 'portal_token',
    resourceId: cleanJti,
    details: { jti: cleanJti },
  });
  return { jti: cleanJti, revoked: true };
}

module.exports = {
  evaluateComplianceGate,
  requestWaiver,
  approveWaiver,
  setGlobalFreeze,
  createAuditorPortal,
  authenticateAuditorPortal,
  getZeroLeakagePortalView,
  addPortalAuditorNote,
  revokePortalJti,
};
