'use strict';

const {
  randomId,
  signCertificate,
  actorLabel,
} = require('./security');
const {
  parseIsoDate,
  getActive409a,
  getOptionPoolSummary,
  getClassIssuedShares,
} = require('./equity-engine');

const VALID_CONSENT_CATEGORIES = new Set([
  'valuation_409a_approval',
  'option_grant_batch',
  'option_pool_expansion',
  'financing_authorization',
  'secondary_transfer',
  'charter_amendment',
]);

const VALID_WAIVER_TYPES = new Set([
  '409a_refresh_grace',
  '83b_filing_exception',
  'option_pool_headroom',
  'rofr_transfer_waiver',
  'closing_condition_waiver',
]);

// --- Board Consent Resolutions (Delaware §141(f) Unanimous / Majority Quorum + Strict SoD) ---
function proposeBoardConsent(store, spec, actor = 'system') {
  const title = String(spec.title || '').trim();
  if (title.length < 3) {
    const err = new Error('Board consent title (>= 3 chars) is required');
    err.statusCode = 400;
    err.code = 'INVALID_CONSENT_TITLE';
    throw err;
  }
  const category = VALID_CONSENT_CATEGORIES.has(String(spec.category || 'option_grant_batch'))
    ? String(spec.category || 'option_grant_batch')
    : 'option_grant_batch';
  const directors = Array.isArray(spec.directors)
    ? Array.from(new Set(spec.directors.map((d) => String(d).trim()).filter(Boolean)))
    : [];
  if (directors.length < 2) {
    const err = new Error('Board consent requires at least 2 distinct directors');
    err.statusCode = 400;
    err.code = 'INSUFFICIENT_DIRECTORS';
    throw err;
  }
  const quorumRule = ['unanimous', 'majority'].includes(String(spec.quorumRule || 'unanimous'))
    ? String(spec.quorumRule || 'unanimous')
    : 'unanimous';
  const requiredApprovals = quorumRule === 'unanimous'
    ? directors.length
    : Math.floor(directors.length / 2) + 1;

  const consent = {
    id: spec.id || randomId('bc', 5),
    consentNumber: store.nextConsentNumber(),
    title,
    category,
    resolutionText: String(spec.resolutionText || 'RESOLVED, that the Board of Directors hereby approves the equity action described herein.').trim(),
    directors,
    quorumRule,
    requiredApprovals,
    votes: [],
    status: 'pending',
    proposedBy: actorLabel(actor),
    proposedAt: new Date().toISOString(),
    adoptedAt: null,
    certificate: null,
  };

  store.state.boardConsents.push(consent);
  store.appendAudit({
    action: 'board_consent.proposed',
    actor,
    resourceType: 'board_consent',
    resourceId: consent.id,
    details: { consentNumber: consent.consentNumber, category, quorumRule, requiredApprovals },
  });
  store.save();
  return consent;
}

function voteBoardConsent(store, consentId, { directorId, vote, notes = '' }, actor = 'system') {
  const consent = store.state.boardConsents.find((c) => c.id === consentId);
  if (!consent) {
    const err = new Error('Board consent not found');
    err.statusCode = 404;
    err.code = 'BOARD_CONSENT_NOT_FOUND';
    throw err;
  }
  if (consent.status !== 'pending') {
    const err = new Error(`Board consent is already finalized (${consent.status})`);
    err.statusCode = 409;
    err.code = 'CONSENT_ALREADY_FINALIZED';
    throw err;
  }
  const dir = String(directorId || actorLabel(actor)).trim();
  if (!consent.directors.includes(dir)) {
    const err = new Error(`Director '${dir}' is not listed on this Board Consent`);
    err.statusCode = 403;
    err.code = 'DIRECTOR_NOT_ELIGIBLE';
    throw err;
  }
  if (consent.votes.some((v) => v.directorId === dir)) {
    const err = new Error(`Director '${dir}' has already voted on this resolution`);
    err.statusCode = 409;
    err.code = 'DUPLICATE_DIRECTOR_VOTE';
    throw err;
  }
  const normalizedVote = String(vote || '').toLowerCase();
  if (!['approve', 'reject', 'abstain'].includes(normalizedVote)) {
    const err = new Error('Vote must be approve, reject, or abstain');
    err.statusCode = 400;
    err.code = 'INVALID_VOTE';
    throw err;
  }

  // Strict SoD check: when unanimous or majority, at least one non-proposer independent approval must exist before adoption
  const actorId = actorLabel(actor);
  const voteRecord = {
    directorId: dir,
    vote: normalizedVote,
    notes: String(notes || '').trim(),
    recordedBy: actorId,
    votedAt: new Date().toISOString(),
  };
  consent.votes.push(voteRecord);

  const approvals = consent.votes.filter((v) => v.vote === 'approve');
  const rejections = consent.votes.filter((v) => v.vote === 'reject');

  if (consent.quorumRule === 'unanimous' && rejections.length > 0) {
    consent.status = 'rejected';
  } else if (rejections.length > consent.directors.length - consent.requiredApprovals) {
    consent.status = 'rejected';
  } else if (approvals.length >= consent.requiredApprovals) {
    // Check that at least one approving vote came from an actor other than proposedBy
    const hasIndependentApprover = approvals.some(
      (v) => v.directorId !== consent.proposedBy && v.recordedBy !== consent.proposedBy
    );
    if (!hasIndependentApprover) {
      // Rollback vote to enforce strict SoD
      consent.votes.pop();
      const err = new Error('Strict Segregation of Duties (SoD): proposer cannot self-adopt Board Consent without independent director approval');
      err.statusCode = 409;
      err.code = 'SOD_VIOLATION';
      throw err;
    }

    consent.status = 'adopted';
    consent.adoptedAt = new Date().toISOString();
    consent.certificate = signCertificate(
      'CFBC1',
      {
        consentId: consent.id,
        consentNumber: consent.consentNumber,
        companyName: store.state.companyName,
        title: consent.title,
        category: consent.category,
        quorumRule: consent.quorumRule,
        directorsApproved: approvals.map((a) => a.directorId),
        adoptedAt: consent.adoptedAt,
      },
      store.state.signingKeys.active
    );
  }

  store.appendAudit({
    action: consent.status === 'adopted' ? 'board_consent.adopted' : 'board_consent.voted',
    actor,
    resourceType: 'board_consent',
    resourceId: consent.id,
    details: { directorId: dir, vote: normalizedVote, status: consent.status },
  });
  store.save();
  return consent;
}

// --- Dual-Control Governance Waivers (Strict SoD) ---
function requestWaiver(store, spec, actor = 'system') {
  const waiverType = String(spec.waiverType || 'closing_condition_waiver');
  if (!VALID_WAIVER_TYPES.has(waiverType)) {
    const err = new Error(`Invalid waiverType: ${waiverType}`);
    err.statusCode = 400;
    err.code = 'INVALID_WAIVER_TYPE';
    throw err;
  }
  const justification = String(spec.justification || '').trim();
  if (justification.length < 5) {
    const err = new Error('Waiver justification (>= 5 chars) is required');
    err.statusCode = 400;
    err.code = 'INVALID_JUSTIFICATION';
    throw err;
  }
  const expiresAt = spec.expiresAt
    ? parseIsoDate(spec.expiresAt).toISOString()
    : new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString();

  const waiver = {
    id: randomId('wvr', 5),
    waiverType,
    targetId: spec.targetId || null,
    justification,
    expiresAt,
    status: 'pending',
    requestedBy: actorLabel(actor),
    requestedAt: new Date().toISOString(),
    decidedBy: null,
    decidedAt: null,
    decisionNotes: '',
  };

  store.state.waivers.push(waiver);
  store.appendAudit({
    action: 'waiver.requested',
    actor,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { waiverType, targetId: waiver.targetId, expiresAt },
  });
  store.save();
  return waiver;
}

function decideWaiver(store, waiverId, { decision, notes = '' }, actor = 'system') {
  const waiver = store.state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Waiver not found');
    err.statusCode = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'pending') {
    const err = new Error(`Waiver already decided (${waiver.status})`);
    err.statusCode = 409;
    err.code = 'WAIVER_ALREADY_DECIDED';
    throw err;
  }
  const decider = actorLabel(actor);
  if (decider === waiver.requestedBy) {
    const err = new Error('Strict Segregation of Duties (SoD): requester cannot approve or reject own waiver');
    err.statusCode = 409;
    err.code = 'SOD_VIOLATION';
    throw err;
  }
  const norm = String(decision || '').toLowerCase();
  if (!['approved', 'rejected'].includes(norm)) {
    const err = new Error('Waiver decision must be approved or rejected');
    err.statusCode = 400;
    err.code = 'INVALID_WAIVER_DECISION';
    throw err;
  }

  waiver.status = norm;
  waiver.decidedBy = decider;
  waiver.decidedAt = new Date().toISOString();
  waiver.decisionNotes = String(notes || '').trim();

  store.appendAudit({
    action: `waiver.${norm}`,
    actor,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { waiverType: waiver.waiverType, decidedBy: decider },
  });
  store.save();
  return waiver;
}

function hasActiveWaiver(store, waiverType, nowIso) {
  const nowMs = parseIsoDate(nowIso || new Date().toISOString()).getTime();
  return store.state.waivers.some(
    (w) => w.waiverType === waiverType && w.status === 'approved' && parseIsoDate(w.expiresAt).getTime() >= nowMs
  );
}

// --- Workspace & Share-Class Freeze Controls ---
function setWorkspaceFreeze(store, frozen, reason = '', actor = 'system') {
  store.state.workspaceFreeze = {
    frozen: Boolean(frozen),
    reason: Boolean(frozen) ? String(reason || 'Closing freeze active').trim() : '',
    updatedAt: new Date().toISOString(),
    updatedBy: actorLabel(actor),
  };
  store.appendAudit({
    action: frozen ? 'freeze.workspace_enabled' : 'freeze.workspace_lifted',
    actor,
    resourceType: 'workspace',
    resourceId: 'workspace',
    details: { frozen: Boolean(frozen), reason: store.state.workspaceFreeze.reason },
  });
  store.save();
  return store.state.workspaceFreeze;
}

function setClassFreeze(store, shareClassId, frozen, reason = '', actor = 'system') {
  const cls = store.state.shareClasses.find((c) => c.id === shareClassId);
  if (!cls) {
    const err = new Error('Share class not found');
    err.statusCode = 404;
    err.code = 'SHARE_CLASS_NOT_FOUND';
    throw err;
  }
  store.state.classFreezes[shareClassId] = {
    frozen: Boolean(frozen),
    reason: Boolean(frozen) ? String(reason || 'Share class freeze active').trim() : '',
    updatedAt: new Date().toISOString(),
    updatedBy: actorLabel(actor),
  };
  store.appendAudit({
    action: frozen ? 'freeze.share_class_enabled' : 'freeze.share_class_lifted',
    actor,
    resourceType: 'share_class',
    resourceId: shareClassId,
    details: { frozen: Boolean(frozen), reason: store.state.classFreezes[shareClassId].reason },
  });
  store.save();
  return store.state.classFreezes[shareClassId];
}

// --- Equity Closing & Due Diligence Readiness Gate ---
function evaluateClosingGate(store, { shareClassId = null, strictWarn = false, nowIso = null } = {}) {
  const now = parseIsoDate(nowIso || new Date().toISOString()).toISOString();
  const blockers = [];
  const warnings = [];

  if (store.state.workspaceFreeze && store.state.workspaceFreeze.frozen) {
    blockers.push({
      code: 'WORKSPACE_FROZEN',
      message: `Workspace is frozen: ${store.state.workspaceFreeze.reason || 'Administrative freeze'}`,
    });
  }
  if (shareClassId && store.state.classFreezes && store.state.classFreezes[shareClassId] && store.state.classFreezes[shareClassId].frozen) {
    blockers.push({
      code: 'SHARE_CLASS_FROZEN',
      message: `Share class ${shareClassId} is frozen`,
    });
  }

  // 1. Audit chain integrity
  const chain = store.verifyAuditChain();
  if (!chain.valid) {
    blockers.push({
      code: 'AUDIT_CHAIN_BROKEN',
      message: `Audit hash chain tampered at seq ${chain.brokenAtSeq}`,
    });
  }

  // 2. Authorized share limits
  for (const cls of store.state.shareClasses) {
    const issued = getClassIssuedShares(store, cls.id);
    if (issued > cls.authorizedShares) {
      blockers.push({
        code: 'OVER_ISSUED_SHARE_CLASS',
        message: `Share class ${cls.name} issued (${issued}) exceeds authorized (${cls.authorizedShares})`,
      });
    }
  }

  // 3. 409A safe-harbor freshness
  const v409 = getActive409a(store, now);
  if (!v409.valid) {
    if (hasActiveWaiver(store, '409a_refresh_grace', now)) {
      warnings.push({
        code: 'VALUATION_409A_WAIVED',
        message: `409A issue (${v409.reason}) covered by active dual-control waiver`,
      });
    } else {
      blockers.push({
        code: `VALUATION_${v409.reason}`,
        message: `No valid safe-harbor 409A valuation active (${v409.reason})`,
      });
    }
  } else if (v409.daysRemaining <= 30) {
    warnings.push({
      code: 'VALUATION_409A_EXPIRING_SOON',
      message: `Active 409A valuation expires in ${v409.daysRemaining} days`,
    });
  }

  // 4. Option pool headroom
  const pool = getOptionPoolSummary(store);
  if (pool.utilizationBps >= 8500) {
    warnings.push({
      code: 'OPTION_POOL_LOW_HEADROOM',
      message: `Option pool utilization at ${(pool.utilizationBps / 100).toFixed(2)}% (${pool.availableShares} shares remaining)`,
    });
  }

  // 5. Overdue 83(b) filings
  const nowMs = parseIsoDate(now).getTime();
  for (const h of store.state.holdings) {
    if (h.status !== 'active') continue;
    if (h.section83bRequired && !h.section83bFiled && h.section83bDeadline) {
      const dlMs = parseIsoDate(h.section83bDeadline).getTime();
      if (nowMs > dlMs) {
        if (hasActiveWaiver(store, '83b_filing_exception', now)) {
          warnings.push({
            code: 'SECTION_83B_OVERDUE_WAIVED',
            message: `Certificate ${h.certificateNumber} 83(b) deadline passed (waiver active)`,
          });
        } else {
          warnings.push({
            code: 'SECTION_83B_MISSED',
            message: `Certificate ${h.certificateNumber} missed statutory 30-day IRC §83(b) filing deadline`,
          });
        }
      }
    }
  }

  // 6. Pending board consents
  const pendingConsents = store.state.boardConsents.filter((c) => c.status === 'pending');
  if (pendingConsents.length > 0) {
    warnings.push({
      code: 'PENDING_BOARD_CONSENTS',
      message: `${pendingConsents.length} board consent resolution(s) awaiting director quorum`,
    });
  }

  const allowed = blockers.length === 0 && (!strictWarn || warnings.length === 0);
  const verdict = blockers.length > 0
    ? 'BLOCK'
    : warnings.length > 0
      ? (strictWarn ? 'BLOCK' : 'WARN')
      : 'PASS';

  return {
    evaluatedAt: now,
    verdict,
    allowed,
    strictWarn: Boolean(strictWarn),
    blockerCount: blockers.length,
    warningCount: warnings.length,
    blockers,
    warnings,
    auditChainValid: chain.valid,
  };
}

module.exports = {
  VALID_CONSENT_CATEGORIES,
  VALID_WAIVER_TYPES,
  proposeBoardConsent,
  voteBoardConsent,
  requestWaiver,
  decideWaiver,
  setWorkspaceFreeze,
  setClassFreeze,
  evaluateClosingGate,
};
