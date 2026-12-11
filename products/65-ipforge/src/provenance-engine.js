'use strict';

const {
  genId,
  nowIso,
  sha256Hex,
  canonicalJson,
  actorLabel,
  signCertificate,
  scrubSecretsInText,
  appendAudit
} = require('./security');

const STRONG_COPYLEFT_LICENSES = new Set(['AGPL-3.0', 'AGPL-3.0-ONLY', 'AGPL-3.0-OR-LATER', 'SSPL-1.0', 'GPL-3.0', 'GPL-3.0-ONLY', 'GPL-2.0', 'GPL-2.0-ONLY']);
const WEAK_COPYLEFT_LICENSES = new Set(['LGPL-2.1', 'LGPL-3.0', 'MPL-2.0', 'EPL-2.0', 'CDDL-1.0']);
const PERMISSIVE_LICENSES = new Set(['MIT', 'APACHE-2.0', 'BSD-2-CLAUSE', 'BSD-3-CLAUSE', 'ISC', 'UNLICENSE', '0BSD', 'ZLIB']);
const UNLICENSED_IDENTIFIERS = new Set(['UNKNOWN', 'NOASSERTION', 'PROPRIETARY_UNLICENSED', 'NONE', '']);

const AI_LICENSE_TIERS = new Set(['enterprise_indemnified', 'team_opt_out', 'individual_unindemnified', 'open_weights_self_hosted']);
const OSS_REMEDIATION_STATUSES = new Set(['open', 'replaced', 'isolated_service', 'commercial_license_acquired', 'waived']);

function createCleanRoomSession(state, input, actor) {
  const name = String(input.name || '').trim();
  const targetRepo = (state.repositories || []).find((r) => r.id === input.repoId);
  if (!name) throw Object.assign(new Error('Clean-room session name is required'), { statusCode: 400, code: 'NAME_REQUIRED' });
  if (!targetRepo) throw Object.assign(new Error('Target repository not found'), { statusCode: 404, code: 'REPOSITORY_NOT_FOUND' });

  const specTeam = Array.from(new Set((Array.isArray(input.specificationTeam) ? input.specificationTeam : []).map((s) => String(s).trim().toLowerCase()).filter(Boolean)));
  const implTeam = Array.from(new Set((Array.isArray(input.implementationTeam) ? input.implementationTeam : []).map((s) => String(s).trim().toLowerCase()).filter(Boolean)));

  // Hard Chinese-Wall Contamination Guard
  const overlap = implTeam.filter((member) => specTeam.includes(member));
  if (overlap.length > 0) {
    throw Object.assign(
      new Error(`Clean-room Chinese-wall violation: ${overlap.join(', ')} appear in both specificationTeam and implementationTeam`),
      { statusCode: 409, code: 'CLEAN_ROOM_CONTAMINATION', contaminatedMembers: overlap }
    );
  }

  const functionalSpecText = scrubSecretsInText(String(input.functionalSpecSummary || ''));
  const session = {
    id: input.id || genId('crm'),
    name: name.slice(0, 140),
    repoId: targetRepo.id,
    repoName: targetRepo.name,
    referenceTarget: String(input.referenceTarget || 'Legacy Third-Party Module').slice(0, 140),
    specificationTeam: specTeam,
    implementationTeam: implTeam,
    functionalSpecSha256: input.functionalSpecSha256 || sha256Hex(functionalSpecText || name),
    functionalSpecSummary: functionalSpecText.slice(0, 1000),
    specReviewApproved: Boolean(input.specReviewApproved),
    status: 'in_progress',
    verifiedBy: null,
    verifiedAt: null,
    certificateId: null,
    certificateToken: null,
    createdBy: actorLabel(actor),
    createdAt: nowIso()
  };
  state.cleanRooms.push(session);
  appendAudit(state, {
    action: 'clean_room.created',
    actor,
    resourceType: 'clean_room',
    resourceId: session.id,
    details: { name: session.name, repoId: targetRepo.id, specTeamCount: specTeam.length, implTeamCount: implTeam.length }
  });
  return session;
}

function addCleanRoomMember(state, sessionId, team, memberEmail, actor) {
  const session = (state.cleanRooms || []).find((c) => c.id === sessionId);
  if (!session) throw Object.assign(new Error('Clean-room session not found'), { statusCode: 404, code: 'CLEAN_ROOM_NOT_FOUND' });
  if (session.status === 'certified') {
    throw Object.assign(new Error('Cannot mutate a certified clean-room session'), { statusCode: 409, code: 'CLEAN_ROOM_LOCKED' });
  }
  const email = String(memberEmail || '').trim().toLowerCase();
  if (!email) throw Object.assign(new Error('memberEmail is required'), { statusCode: 400, code: 'EMAIL_REQUIRED' });

  if (team === 'implementation') {
    if (session.specificationTeam.includes(email)) {
      throw Object.assign(new Error(`Contamination blocked: ${email} is already on the specificationTeam`), {
        statusCode: 409,
        code: 'CLEAN_ROOM_CONTAMINATION'
      });
    }
    if (!session.implementationTeam.includes(email)) session.implementationTeam.push(email);
  } else if (team === 'specification') {
    if (session.implementationTeam.includes(email)) {
      throw Object.assign(new Error(`Contamination blocked: ${email} is already on the implementationTeam`), {
        statusCode: 409,
        code: 'CLEAN_ROOM_CONTAMINATION'
      });
    }
    if (!session.specificationTeam.includes(email)) session.specificationTeam.push(email);
  } else {
    throw Object.assign(new Error('team must be "specification" or "implementation"'), { statusCode: 400, code: 'INVALID_TEAM' });
  }

  appendAudit(state, {
    action: 'clean_room.member_added',
    actor,
    resourceType: 'clean_room',
    resourceId: session.id,
    details: { team, memberEmail: email }
  });
  return session;
}

function certifyCleanRoomSession(state, sessionId, input, actor) {
  const session = (state.cleanRooms || []).find((c) => c.id === sessionId);
  if (!session) throw Object.assign(new Error('Clean-room session not found'), { statusCode: 404, code: 'CLEAN_ROOM_NOT_FOUND' });
  if (session.status === 'certified') {
    throw Object.assign(new Error('Clean-room session is already certified'), { statusCode: 409, code: 'ALREADY_CERTIFIED' });
  }
  const reviewer = actorLabel(actor).toLowerCase();
  // Strict SoD: independent verifier cannot be in specificationTeam, implementationTeam, or creator
  if (
    session.specificationTeam.includes(reviewer) ||
    session.implementationTeam.includes(reviewer) ||
    session.createdBy.toLowerCase() === reviewer
  ) {
    throw Object.assign(
      new Error('Strict Separation of Duties: Clean-room certifier cannot be the creator or a member of either clean-room team'),
      { statusCode: 409, code: 'SELF_CERTIFICATION_FORBIDDEN' }
    );
  }
  if (session.specificationTeam.length === 0 || session.implementationTeam.length === 0) {
    throw Object.assign(new Error('Both specificationTeam and implementationTeam must have at least 1 member'), {
      statusCode: 409,
      code: 'INCOMPLETE_CLEAN_ROOM_TEAMS'
    });
  }
  const implCommitSha = String(input.implementationCommitSha || '').trim();
  if (implCommitSha.length < 7) {
    throw Object.assign(new Error('Valid implementationCommitSha (>= 7 chars) is required'), {
      statusCode: 400,
      code: 'COMMIT_SHA_REQUIRED'
    });
  }

  session.specReviewApproved = true;
  session.implementationCommitSha = implCommitSha;
  session.status = 'certified';
  session.verifiedBy = actorLabel(actor);
  session.verifiedAt = nowIso();

  const cert = signCertificate(state, 'IPCR1', {
    cleanRoomId: session.id,
    name: session.name,
    repoId: session.repoId,
    functionalSpecSha256: session.functionalSpecSha256,
    implementationCommitSha: session.implementationCommitSha,
    specTeamDigest: sha256Hex(canonicalJson([...session.specificationTeam].sort())),
    implTeamDigest: sha256Hex(canonicalJson([...session.implementationTeam].sort())),
    verifiedBy: session.verifiedBy,
    verifiedAt: session.verifiedAt
  });
  session.certificateId = cert.certId;
  session.certificateToken = cert.token;
  state.certificates.push(cert);

  appendAudit(state, {
    action: 'clean_room.certified',
    actor,
    resourceType: 'clean_room',
    resourceId: session.id,
    details: { certificateId: cert.certId, implementationCommitSha: implCommitSha }
  });
  return { session, certificate: cert };
}

function recordAiProvenance(state, input, actor) {
  const repo = (state.repositories || []).find((r) => r.id === input.repoId);
  if (!repo) throw Object.assign(new Error('Repository not found'), { statusCode: 404, code: 'REPOSITORY_NOT_FOUND' });

  const toolName = String(input.toolName || '').trim();
  if (!toolName) throw Object.assign(new Error('toolName is required'), { statusCode: 400, code: 'TOOL_NAME_REQUIRED' });
  const licenseTier = String(input.licenseTier || 'enterprise_indemnified').trim();
  if (!AI_LICENSE_TIERS.has(licenseTier)) {
    throw Object.assign(new Error(`Invalid AI licenseTier: ${licenseTier}`), { statusCode: 400, code: 'INVALID_LICENSE_TIER' });
  }
  const estimatedAiLocPctBps = Math.max(0, Math.min(10000, Math.round(Number(input.estimatedAiLocPctBps || 0))));
  const humanAuthorshipBps = 10000 - estimatedAiLocPctBps;
  const trainingOptOut = Boolean(input.trainingOptOut);
  const humanSubstantialModificationVerified = Boolean(input.humanSubstantialModificationVerified);

  const policyFlags = [];
  if (!trainingOptOut) {
    policyFlags.push({
      code: 'TRAINING_OPT_OUT_MISSING',
      severity: repo.tier === 'tier_0_core' ? 'critical' : 'high',
      message: `${toolName} lacks zero-data-retention / training opt-out on ${repo.name}.`
    });
  }
  if (licenseTier === 'individual_unindemnified') {
    policyFlags.push({
      code: 'UNINDEMNIFIED_AI_TOOL',
      severity: repo.tier === 'tier_0_core' ? 'critical' : 'high',
      message: `${toolName} uses unindemnified individual tier on ${repo.name}.`
    });
  }
  if (estimatedAiLocPctBps > 5000 && !humanSubstantialModificationVerified) {
    policyFlags.push({
      code: 'HIGH_AI_UNMODIFIED_RISK',
      severity: 'high',
      message: `USCO Copyrightability Risk: ${(estimatedAiLocPctBps / 100).toFixed(2)}% AI-generated LOC lacks verified substantial human creative modification.`
    });
  }

  const record = {
    id: input.id || genId('aip'),
    repoId: repo.id,
    repoName: repo.name,
    repoTier: repo.tier,
    releaseTag: String(input.releaseTag || 'v1.0.0').slice(0, 60),
    toolName: toolName.slice(0, 80),
    licenseTier,
    trainingOptOut,
    estimatedAiLocPctBps,
    humanAuthorshipBps,
    humanSubstantialModificationVerified,
    copyrightabilityStatus:
      estimatedAiLocPctBps <= 5000 || humanSubstantialModificationVerified ? 'human_authored_defensible' : 'at_risk_usco_review',
    policyFlags,
    remediated: false,
    recordedBy: actorLabel(actor),
    recordedAt: nowIso()
  };

  state.aiProvenance.push(record);
  appendAudit(state, {
    action: 'ai_provenance.recorded',
    actor,
    resourceType: 'ai_provenance',
    resourceId: record.id,
    details: { repoId: repo.id, toolName, licenseTier, trainingOptOut, flagCount: policyFlags.length }
  });
  return record;
}

function classifyOssLicense(spdxId, linkageMode, repoTier) {
  const norm = String(spdxId || '').trim().toUpperCase();
  const linkage = String(linkageMode || 'linked_library').trim();

  if (UNLICENSED_IDENTIFIERS.has(norm)) {
    return {
      category: 'unlicensed',
      severity: repoTier === 'tier_0_core' ? 'critical' : 'high',
      reason: 'Missing or proprietary unlicensed dependency poses copyright infringement risk.'
    };
  }
  if (STRONG_COPYLEFT_LICENSES.has(norm)) {
    const isNetworkCopyleft = norm.startsWith('AGPL') || norm.startsWith('SSPL');
    const isCritical = isNetworkCopyleft || linkage === 'linked_library' || linkage === 'vendored_source';
    return {
      category: 'strong_copyleft',
      severity: isCritical ? 'critical' : 'high',
      reason: `${norm} (${linkage}) triggers reciprocal source disclosure obligations in commercial SaaS/proprietary distribution.`
    };
  }
  if (WEAK_COPYLEFT_LICENSES.has(norm)) {
    return {
      category: 'weak_copyleft',
      severity: linkage === 'vendored_source' ? 'high' : 'medium',
      reason: `${norm} requires file/library-level modification disclosure and dynamic linking compliance.`
    };
  }
  if (PERMISSIVE_LICENSES.has(norm)) {
    return {
      category: 'permissive',
      severity: 'low',
      reason: `${norm} is commercially permissive (attribution notice required).`
    };
  }
  return {
    category: 'custom_review',
    severity: 'medium',
    reason: `Non-standard license "${norm}" requires legal counsel review.`
  };
}

function recordOssFinding(state, input, actor) {
  const repo = (state.repositories || []).find((r) => r.id === input.repoId);
  if (!repo) throw Object.assign(new Error('Repository not found'), { statusCode: 404, code: 'REPOSITORY_NOT_FOUND' });

  const packageName = String(input.packageName || '').trim();
  if (!packageName) throw Object.assign(new Error('packageName is required'), { statusCode: 400, code: 'PACKAGE_NAME_REQUIRED' });
  const spdxLicense = String(input.spdxLicense || 'UNKNOWN').trim();
  const linkageMode = String(input.linkageMode || 'linked_library').trim();
  const classification = classifyOssLicense(spdxLicense, linkageMode, repo.tier);

  const finding = {
    id: input.id || genId('oss'),
    repoId: repo.id,
    repoName: repo.name,
    repoTier: repo.tier,
    packageName: packageName.slice(0, 120),
    version: String(input.version || '1.0.0').slice(0, 40),
    spdxLicense: spdxLicense.toUpperCase(),
    linkageMode,
    category: classification.category,
    severity: classification.severity,
    reason: classification.reason,
    status: input.status && OSS_REMEDIATION_STATUSES.has(input.status) ? input.status : 'open',
    remediationNotes: input.remediationNotes ? scrubSecretsInText(String(input.remediationNotes)).slice(0, 500) : null,
    recordedBy: actorLabel(actor),
    recordedAt: nowIso()
  };
  state.ossFindings.push(finding);
  appendAudit(state, {
    action: 'oss_finding.recorded',
    actor,
    resourceType: 'oss_finding',
    resourceId: finding.id,
    details: { repoId: repo.id, packageName, spdxLicense: finding.spdxLicense, severity: finding.severity }
  });
  return finding;
}

function updateOssFinding(state, findingId, input, actor) {
  const finding = (state.ossFindings || []).find((f) => f.id === findingId);
  if (!finding) throw Object.assign(new Error('OSS finding not found'), { statusCode: 404, code: 'OSS_FINDING_NOT_FOUND' });
  const nextStatus = String(input.status || '').trim();
  if (!OSS_REMEDIATION_STATUSES.has(nextStatus)) {
    throw Object.assign(new Error(`Invalid OSS status: ${nextStatus}`), { statusCode: 400, code: 'INVALID_STATUS' });
  }
  finding.status = nextStatus;
  if (input.remediationNotes) {
    finding.remediationNotes = scrubSecretsInText(String(input.remediationNotes)).slice(0, 500);
  }
  finding.updatedBy = actorLabel(actor);
  finding.updatedAt = nowIso();
  appendAudit(state, {
    action: 'oss_finding.updated',
    actor,
    resourceType: 'oss_finding',
    resourceId: finding.id,
    details: { status: finding.status }
  });
  return finding;
}

module.exports = {
  STRONG_COPYLEFT_LICENSES,
  WEAK_COPYLEFT_LICENSES,
  PERMISSIVE_LICENSES,
  AI_LICENSE_TIERS,
  OSS_REMEDIATION_STATUSES,
  createCleanRoomSession,
  addCleanRoomMember,
  certifyCleanRoomSession,
  recordAiProvenance,
  classifyOssLicense,
  recordOssFinding,
  updateOssFinding
};
