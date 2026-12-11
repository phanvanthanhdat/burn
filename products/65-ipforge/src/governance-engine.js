'use strict';

const {
  genId,
  nowIso,
  sha256Hex,
  canonicalJson,
  actorLabel,
  signCertificate,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  revokePortalJti,
  scrubSecretsInText,
  appendAudit
} = require('./security');
const { computeCoverageSummary } = require('./assignment-engine');
const { listConflictFindings } = require('./conflict-engine');
const { listEvaluatedAssets } = require('./asset-engine');

const PACK_TYPES = new Set(['ma_acquisition', 'series_a_c_financing', 'enterprise_ip_indemnification', 'ipo_readiness']);

function createDiligencePack(state, input, actor) {
  const name = String(input.name || '').trim();
  if (!name) throw Object.assign(new Error('Diligence pack name is required'), { statusCode: 400, code: 'NAME_REQUIRED' });
  const packType = String(input.packType || 'ma_acquisition').trim();
  if (!PACK_TYPES.has(packType)) {
    throw Object.assign(new Error(`Invalid packType: ${packType}`), { statusCode: 400, code: 'INVALID_PACK_TYPE' });
  }
  const repoIds = Array.isArray(input.repoIds) && input.repoIds.length > 0
    ? Array.from(new Set(input.repoIds.map(String)))
    : (state.repositories || []).map((r) => r.id);

  const pack = {
    id: input.id || genId('pack'),
    name: name.slice(0, 140),
    packType,
    counterpartyName: String(input.counterpartyName || 'Prospective Acquirer / Lead Investor').slice(0, 140),
    targetCloseDate: input.targetCloseDate || null,
    repoIds,
    internalLegalNotes: input.internalLegalNotes ? scrubSecretsInText(String(input.internalLegalNotes)).slice(0, 1500) : '',
    preparedBy: actorLabel(actor),
    preparedAt: nowIso(),
    status: 'draft',
    certifiedBy: null,
    certifiedAt: null,
    certifiedSnapshot: null,
    certificateId: null,
    certificateToken: null,
    buyerNotes: []
  };
  state.diligencePacks.push(pack);
  appendAudit(state, {
    action: 'diligence_pack.created',
    actor,
    resourceType: 'diligence_pack',
    resourceId: pack.id,
    details: { name: pack.name, packType, repoCount: repoIds.length }
  });
  return pack;
}

function getActiveWaivers(state, scopeId) {
  const now = Date.now();
  return (state.waivers || []).filter((w) => {
    if (w.status !== 'approved') return false;
    if (w.expiresAt && Date.parse(w.expiresAt) < now) return false;
    if (scopeId && w.scopeId && w.scopeId !== 'workspace' && w.scopeId !== scopeId) return false;
    return true;
  });
}

function requestWaiver(state, input, actor) {
  const blockerCode = String(input.blockerCode || '').trim();
  const rationale = String(input.rationale || '').trim();
  if (!blockerCode) throw Object.assign(new Error('blockerCode is required'), { statusCode: 400, code: 'BLOCKER_CODE_REQUIRED' });
  if (rationale.length < 10) {
    throw Object.assign(new Error('Waiver rationale must be at least 10 characters'), { statusCode: 400, code: 'RATIONALE_TOO_SHORT' });
  }
  const ttlDays = Math.max(1, Math.min(90, Number(input.ttlDays || 30)));
  const scopeId = String(input.scopeId || 'workspace').trim();
  const payloadHash = sha256Hex(canonicalJson({ scopeId, blockerCode, rationale }));

  const waiver = {
    id: genId('waiv'),
    scopeId,
    blockerCode,
    rationale: scrubSecretsInText(rationale).slice(0, 1000),
    payloadSha256: payloadHash,
    status: 'pending',
    requestedBy: actorLabel(actor),
    requestedAt: nowIso(),
    approvedBy: null,
    approvedAt: null,
    expiresAt: new Date(Date.now() + ttlDays * 24 * 3600 * 1000).toISOString(),
    certificateId: null,
    certificateToken: null
  };
  state.waivers.push(waiver);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { scopeId, blockerCode, ttlDays }
  });
  return waiver;
}

function approveWaiver(state, waiverId, actor) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) throw Object.assign(new Error('Waiver not found'), { statusCode: 404, code: 'WAIVER_NOT_FOUND' });
  if (waiver.status !== 'pending') {
    throw Object.assign(new Error(`Waiver is already ${waiver.status}`), { statusCode: 409, code: 'WAIVER_NOT_PENDING' });
  }
  // Strict Separation of Duties (SoD)
  if (waiver.requestedBy.toLowerCase() === actorLabel(actor).toLowerCase()) {
    throw Object.assign(new Error('Strict Separation of Duties: Waiver requester cannot approve their own legal exception waiver'), {
      statusCode: 409,
      code: 'SELF_APPROVAL_FORBIDDEN'
    });
  }

  waiver.status = 'approved';
  waiver.approvedBy = actorLabel(actor);
  waiver.approvedAt = nowIso();

  const cert = signCertificate(state, 'IPWA1', {
    waiverId: waiver.id,
    scopeId: waiver.scopeId,
    blockerCode: waiver.blockerCode,
    payloadSha256: waiver.payloadSha256,
    requestedBy: waiver.requestedBy,
    approvedBy: waiver.approvedBy,
    expiresAt: waiver.expiresAt
  });
  waiver.certificateId = cert.certId;
  waiver.certificateToken = cert.token;
  state.certificates.push(cert);

  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { blockerCode: waiver.blockerCode, certificateId: cert.certId }
  });
  return { waiver, certificate: cert };
}

function evaluateDiligenceGate(state, options = {}) {
  const packId = options.packId || null;
  const repoId = options.repoId || null;
  const pack = packId ? (state.diligencePacks || []).find((p) => p.id === packId) : null;
  if (packId && !pack) {
    throw Object.assign(new Error('Diligence pack not found'), { statusCode: 404, code: 'PACK_NOT_FOUND' });
  }

  const scopedRepoIds = repoId
    ? [repoId]
    : pack && Array.isArray(pack.repoIds) && pack.repoIds.length > 0
      ? pack.repoIds
      : (state.repositories || []).map((r) => r.id);

  const scopeId = packId || repoId || 'workspace';
  const activeWaivers = getActiveWaivers(state, scopeId);
  const waivedCodes = new Set(activeWaivers.map((w) => w.blockerCode));

  const blockers = [];
  const waivedBlockers = [];

  function addBlocker(code, severity, message, details = {}) {
    const entry = { code, severity, message, details };
    if (code !== 'GLOBAL_FREEZE_ACTIVE' && (waivedCodes.has(code) || waivedCodes.has('*'))) {
      waivedBlockers.push(entry);
    } else {
      blockers.push(entry);
    }
  }

  // 1. Global IP Freeze overrides everything (cannot be waived)
  if (state.workspace.globalFreeze) {
    addBlocker('GLOBAL_FREEZE_ACTIVE', 'critical', `Workspace Global IP Freeze active: ${state.workspace.globalFreezeReason || 'Litigation/M&A Hold'}`);
  }

  // 2. Core PIIA / Pre-Incorporation / Contractor Present-Tense Assignment Blockers
  const coverage = computeCoverageSummary(state, { repoId: repoId || undefined });
  for (const gap of coverage.gaps) {
    if (gap.severity === 'critical') {
      addBlocker('MISSING_CORE_PIIA', 'critical', gap.message, { contributorId: gap.contributorId, gapCode: gap.code });
    }
  }

  // 3. Unresolved High-Overlap Prior Invention Conflicts
  const conflicts = listConflictFindings(state);
  for (const cf of conflicts) {
    if (cf.code === 'HIGH_OVERLAP_CONFLICT') {
      addBlocker(
        'UNRESOLVED_PRIOR_INVENTION_CONFLICT',
        cf.severity,
        `Prior invention "${cf.title}" has overlap score ${cf.overlapScore}/100 and status "${cf.status}".`,
        { inventionId: cf.inventionId, overlapScore: cf.overlapScore }
      );
    }
  }

  // 4. Critical Open-Source Copyleft / Unlicensed Contamination in Scoped Repos
  for (const f of state.ossFindings || []) {
    if (scopedRepoIds.includes(f.repoId) && f.status === 'open' && f.severity === 'critical') {
      addBlocker(
        'CRITICAL_OSS_CONTAMINATION',
        'critical',
        `Critical OSS license risk (${f.spdxLicense}) in ${f.repoName}: ${f.packageName}@${f.version}.`,
        { findingId: f.id, repoId: f.repoId, spdxLicense: f.spdxLicense }
      );
    }
  }

  // 5. Formal IP Asset Entity Title Mismatch or Breached Statutory Deadline on Critical Assets
  const assets = listEvaluatedAssets(state);
  for (const a of assets) {
    for (const iss of a.issues) {
      if (iss.code === 'TITLE_ASSIGNMENT_MISMATCH' && a.criticality === 'critical') {
        addBlocker('ASSET_TITLE_MISMATCH', 'critical', iss.message, { assetId: a.id, registeredOwner: a.registeredOwner });
      }
      if (iss.code === 'STATUTORY_DEADLINE_BREACHED' && a.criticality === 'critical') {
        addBlocker('ASSET_DEADLINE_BREACHED', 'critical', iss.message, { assetId: a.id });
      }
    }
  }

  // 6. Unindemnified / Non-Opt-Out AI Coding Tool on Tier-0 Core Repos
  for (const ai of state.aiProvenance || []) {
    if (scopedRepoIds.includes(ai.repoId) && !ai.remediated && ai.repoTier === 'tier_0_core') {
      const hasCritFlag = (ai.policyFlags || []).some((pf) => pf.severity === 'critical');
      if (hasCritFlag) {
        addBlocker(
          'UNINDEMNIFIED_AI_POLICY_BREACH',
          'critical',
          `AI tool "${ai.toolName}" (${ai.licenseTier}, trainingOptOut=${ai.trainingOptOut}) violates core-repo IP provenance policy in ${ai.repoName}.`,
          { aiProvenanceId: ai.id, repoId: ai.repoId }
        );
      }
    }
  }

  const decision = blockers.length === 0 ? 'ALLOW' : 'BLOCK';
  return {
    decision,
    allowed: decision === 'ALLOW',
    statusCode: state.workspace.globalFreeze ? 423 : decision === 'ALLOW' ? 200 : 409,
    code: state.workspace.globalFreeze ? 'GLOBAL_FREEZE_ACTIVE' : decision === 'ALLOW' ? 'DILIGENCE_GATE_PASSED' : 'DILIGENCE_GATE_BLOCKED',
    scopeId,
    legalEntityName: state.workspace.legalEntityName,
    evaluatedAt: nowIso(),
    contributorCoverageBps: coverage.contributorCoverageBps,
    commitCoverageBps: coverage.commitCoverageBps,
    blockerCount: blockers.length,
    waivedBlockerCount: waivedBlockers.length,
    blockers,
    waivedBlockers,
    activeWaiverIds: activeWaivers.map((w) => w.id)
  };
}

function certifyDiligencePack(state, packId, actor) {
  const pack = (state.diligencePacks || []).find((p) => p.id === packId);
  if (!pack) throw Object.assign(new Error('Diligence pack not found'), { statusCode: 404, code: 'PACK_NOT_FOUND' });
  if (pack.status === 'certified') {
    throw Object.assign(new Error('Diligence pack is already certified and locked'), { statusCode: 409, code: 'PACK_ALREADY_CERTIFIED' });
  }
  // Strict SoD: preparer cannot self-certify
  if (pack.preparedBy.toLowerCase() === actorLabel(actor).toLowerCase()) {
    throw Object.assign(
      new Error('Strict Separation of Duties: Diligence pack preparer cannot self-certify M&A IP chain-of-title'),
      { statusCode: 409, code: 'SELF_CERTIFICATION_FORBIDDEN' }
    );
  }
  const gate = evaluateDiligenceGate(state, { packId });
  if (!gate.allowed) {
    throw Object.assign(
      new Error(`Cannot certify diligence pack while ${gate.blockerCount} blocking IP finding(s) remain unwaived`),
      { statusCode: gate.statusCode, code: gate.code, gate }
    );
  }

  const coverage = computeCoverageSummary(state);
  const assets = listEvaluatedAssets(state);
  const snapshot = {
    legalEntityName: state.workspace.legalEntityName,
    incorporationDate: state.workspace.incorporationDate,
    contributorCoverageBps: coverage.contributorCoverageBps,
    commitCoverageBps: coverage.commitCoverageBps,
    totalContributors: coverage.totalContributors,
    coveredContributors: coverage.coveredContributors,
    certifiedCleanRooms: (state.cleanRooms || []).filter((c) => c.status === 'certified').length,
    totalIpAssets: assets.length,
    alignedIpAssets: assets.filter((a) => a.titleMatchesEntity).length,
    waivedBlockerCount: gate.waivedBlockerCount,
    activeWaiverIds: gate.activeWaiverIds,
    coverageSha256: coverage.coverageSha256
  };

  pack.status = 'certified';
  pack.certifiedBy = actorLabel(actor);
  pack.certifiedAt = nowIso();
  pack.certifiedSnapshot = snapshot;

  const cert = signCertificate(state, 'IPDD1', {
    packId: pack.id,
    packName: pack.name,
    packType: pack.packType,
    legalEntityName: state.workspace.legalEntityName,
    preparedBy: pack.preparedBy,
    certifiedBy: pack.certifiedBy,
    certifiedAt: pack.certifiedAt,
    snapshotSha256: sha256Hex(canonicalJson(snapshot)),
    contributorCoverageBps: snapshot.contributorCoverageBps,
    commitCoverageBps: snapshot.commitCoverageBps
  });

  pack.certificateId = cert.certId;
  pack.certificateToken = cert.token;
  state.certificates.push(cert);

  appendAudit(state, {
    action: 'diligence_pack.certified',
    actor,
    resourceType: 'diligence_pack',
    resourceId: pack.id,
    details: { certificateId: cert.certId, commitCoverageBps: snapshot.commitCoverageBps }
  });
  return { pack, certificate: cert };
}

function setGlobalFreeze(state, enabled, reason, actor) {
  state.workspace.globalFreeze = Boolean(enabled);
  state.workspace.globalFreezeReason = state.workspace.globalFreeze
    ? String(reason || 'M&A / Litigation Hold — Global IP Freeze Active').slice(0, 240)
    : null;
  appendAudit(state, {
    action: state.workspace.globalFreeze ? 'workspace.freeze_enabled' : 'workspace.freeze_disabled',
    actor,
    resourceType: 'workspace',
    resourceId: 'global',
    details: { globalFreeze: state.workspace.globalFreeze, reason: state.workspace.globalFreezeReason }
  });
  return {
    globalFreeze: state.workspace.globalFreeze,
    globalFreezeReason: state.workspace.globalFreezeReason
  };
}

function createDiligencePortal(state, input, actor) {
  const pack = (state.diligencePacks || []).find((p) => p.id === input.packId);
  if (!pack) throw Object.assign(new Error('Diligence pack not found'), { statusCode: 404, code: 'PACK_NOT_FOUND' });
  const slug = String(input.slug || `ma-${pack.id.slice(-6)}`).toLowerCase().replace(/[^a-z0-9-]/g, '-').slice(0, 60);
  const pin = String(input.pin || '').trim();
  if (pin.length < 6) throw Object.assign(new Error('Portal PIN must be at least 6 characters'), { statusCode: 400, code: 'PIN_TOO_SHORT' });
  if ((state.diligencePortals || []).some((p) => p.slug === slug)) {
    throw Object.assign(new Error(`Portal slug "${slug}" already exists`), { statusCode: 409, code: 'DUPLICATE_PORTAL_SLUG' });
  }

  const portal = {
    id: genId('prtl'),
    slug,
    packId: pack.id,
    buyerFirmName: String(input.buyerFirmName || pack.counterpartyName).slice(0, 120),
    pinHash: hashPin(pin),
    active: true,
    issuedJtis: [],
    createdBy: actorLabel(actor),
    createdAt: nowIso()
  };
  state.diligencePortals.push(portal);
  appendAudit(state, {
    action: 'portal.created',
    actor,
    resourceType: 'diligence_portal',
    resourceId: portal.id,
    details: { slug, packId: pack.id, buyerFirmName: portal.buyerFirmName }
  });
  return {
    id: portal.id,
    slug: portal.slug,
    packId: portal.packId,
    buyerFirmName: portal.buyerFirmName,
    active: portal.active,
    createdAt: portal.createdAt
  };
}

function authenticatePortal(state, slug, pin) {
  const portal = (state.diligencePortals || []).find((p) => p.slug === slug && p.active);
  if (!portal) throw Object.assign(new Error('Diligence portal not found or inactive'), { statusCode: 404, code: 'PORTAL_NOT_FOUND' });
  if (!verifyPin(pin, portal.pinHash)) {
    throw Object.assign(new Error('Invalid portal access PIN'), { statusCode: 401, code: 'INVALID_PORTAL_PIN' });
  }
  const issued = issuePortalToken(state, portal.slug, portal.packId, 3600);
  portal.issuedJtis.push(issued.jti);
  appendAudit(state, {
    action: 'portal.authenticated',
    actor: `portal:${portal.buyerFirmName}`,
    resourceType: 'diligence_portal',
    resourceId: portal.id,
    details: { slug: portal.slug, jti: issued.jti }
  });
  return {
    token: issued.token,
    jti: issued.jti,
    expiresAt: issued.expiresAt,
    slug: portal.slug,
    buyerFirmName: portal.buyerFirmName
  };
}

function getZeroLeakagePortalView(state, slug, token) {
  const check = verifyPortalToken(state, token, slug);
  if (!check.valid) {
    throw Object.assign(new Error(`Portal authentication failed: ${check.code}`), { statusCode: 401, code: check.code });
  }
  const portal = (state.diligencePortals || []).find((p) => p.slug === slug && p.active);
  if (!portal) throw Object.assign(new Error('Diligence portal not found or revoked'), { statusCode: 404, code: 'PORTAL_NOT_FOUND' });
  const pack = (state.diligencePacks || []).find((p) => p.id === portal.packId);
  if (!pack) throw Object.assign(new Error('Associated diligence pack not found'), { statusCode: 404, code: 'PACK_NOT_FOUND' });

  const coverage = computeCoverageSummary(state);
  const gate = evaluateDiligenceGate(state, { packId: pack.id });
  const assets = listEvaluatedAssets(state);

  // Strict Zero-Leakage Projection: NO personal emails, NO home addresses, NO internalLegalNotes, NO vault ciphertexts/plaintexts, NO other packs
  return {
    portalSlug: portal.slug,
    buyerFirmName: portal.buyerFirmName,
    legalEntityName: state.workspace.legalEntityName,
    corporateForm: state.workspace.corporateForm,
    incorporationDate: state.workspace.incorporationDate,
    pack: {
      id: pack.id,
      name: pack.name,
      packType: pack.packType,
      status: pack.status,
      certifiedBy: pack.certifiedBy,
      certifiedAt: pack.certifiedAt,
      certificateId: pack.certificateId,
      certificateToken: pack.certificateToken
    },
    gateSummary: {
      decision: gate.decision,
      blockerCount: gate.blockerCount,
      waivedBlockerCount: gate.waivedBlockerCount
    },
    chainOfTitle: {
      totalContributors: coverage.totalContributors,
      coveredContributors: coverage.coveredContributors,
      contributorCoverageBps: coverage.contributorCoverageBps,
      commitCoverageBps: coverage.commitCoverageBps,
      byRepo: coverage.byRepo,
      anonymizedRoster: coverage.evaluations.map((e, idx) => ({
        contributorCode: `CTR-${String(idx + 1).padStart(3, '0')}`,
        contributorType: e.contributorType,
        jurisdictionState: e.jurisdictionState,
        commitCount: e.commitCount,
        chainOfTitleClear: e.chainOfTitleClear,
        status: e.status
      }))
    },
    priorInventionSummary: {
      totalDisclosed: (state.priorInventions || []).length,
      unresolvedConflicts: listConflictFindings(state).filter((f) => f.code === 'HIGH_OVERLAP_CONFLICT').length
    },
    cleanRoomCertificates: (state.cleanRooms || [])
      .filter((c) => c.status === 'certified')
      .map((c) => ({
        id: c.id,
        name: c.name,
        repoName: c.repoName,
        certificateId: c.certificateId,
        certificateToken: c.certificateToken,
        verifiedAt: c.verifiedAt
      })),
    ipAssets: assets.map((a) => ({
      id: a.id,
      assetType: a.assetType,
      title: a.title,
      jurisdiction: a.jurisdiction,
      registrationNumber: a.registrationNumber,
      titleMatchesEntity: a.titleMatchesEntity,
      deadlineStatus: a.deadlineStatus
    })),
    buyerNotes: pack.buyerNotes || []
  };
}

function addPortalBuyerNote(state, slug, token, input) {
  const check = verifyPortalToken(state, token, slug);
  if (!check.valid) {
    throw Object.assign(new Error(`Portal authentication failed: ${check.code}`), { statusCode: 401, code: check.code });
  }
  const portal = (state.diligencePortals || []).find((p) => p.slug === slug && p.active);
  if (!portal) throw Object.assign(new Error('Portal not found'), { statusCode: 404, code: 'PORTAL_NOT_FOUND' });
  const pack = (state.diligencePacks || []).find((p) => p.id === portal.packId);
  if (!pack) throw Object.assign(new Error('Pack not found'), { statusCode: 404, code: 'PACK_NOT_FOUND' });

  const message = scrubSecretsInText(String(input.message || '').trim());
  if (message.length < 4) {
    throw Object.assign(new Error('Diligence inquiry note must be at least 4 characters'), { statusCode: 400, code: 'NOTE_TOO_SHORT' });
  }
  const note = {
    id: genId('bnote'),
    author: String(input.author || portal.buyerFirmName).slice(0, 100),
    category: String(input.category || 'chain_of_title_inquiry').slice(0, 60),
    message: message.slice(0, 1200),
    createdAt: nowIso()
  };
  pack.buyerNotes.push(note);
  appendAudit(state, {
    action: 'portal.buyer_note_submitted',
    actor: `portal:${note.author}`,
    resourceType: 'diligence_pack',
    resourceId: pack.id,
    details: { noteId: note.id, category: note.category }
  });
  return note;
}

function revokePortalAccess(state, portalId, actor) {
  const portal = (state.diligencePortals || []).find((p) => p.id === portalId || p.slug === portalId);
  if (!portal) throw Object.assign(new Error('Diligence portal not found'), { statusCode: 404, code: 'PORTAL_NOT_FOUND' });
  portal.active = false;
  for (const jti of portal.issuedJtis || []) {
    revokePortalJti(state, jti);
  }
  appendAudit(state, {
    action: 'portal.revoked',
    actor,
    resourceType: 'diligence_portal',
    resourceId: portal.id,
    details: { slug: portal.slug, revokedJtiCount: (portal.issuedJtis || []).length }
  });
  return {
    id: portal.id,
    slug: portal.slug,
    active: false,
    revokedJtiCount: (portal.issuedJtis || []).length
  };
}

module.exports = {
  PACK_TYPES,
  createDiligencePack,
  requestWaiver,
  approveWaiver,
  evaluateDiligenceGate,
  certifyDiligencePack,
  setGlobalFreeze,
  createDiligencePortal,
  authenticatePortal,
  getZeroLeakagePortalView,
  addPortalBuyerNote,
  revokePortalAccess
};
