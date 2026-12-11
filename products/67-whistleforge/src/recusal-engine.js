'use strict';

const { randomId, actorLabel, signCertificate, appendAudit } = require('./security');

function normalizeTokenText(value) {
  return String(value || '')
    .toLowerCase()
    .replace(/[^a-z0-9@._\s-]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function addInvestigator(state, input, actor) {
  const name = String(input.name || '').trim();
  const email = String(input.email || '').trim().toLowerCase();
  const title = String(input.title || 'Compliance Officer').trim();
  const department = String(input.department || 'Compliance').trim();
  if (!name || !email) {
    const err = new Error('Investigator requires name and email.');
    err.status = 400;
    err.code = 'INVALID_INVESTIGATOR';
    throw err;
  }
  const investigator = {
    id: input.id ? String(input.id).trim() : randomId('inv', 5),
    name,
    email,
    title,
    department,
    role: String(input.role || 'investigator'),
    isIndependentExternal: Boolean(input.isIndependentExternal),
    isBoardAuditMember: Boolean(input.isBoardAuditMember),
    apiActorId: input.apiActorId ? String(input.apiActorId).trim() : null,
    aliases: Array.isArray(input.aliases) ? input.aliases.map((a) => String(a).trim()).filter(Boolean) : [],
    active: input.active !== false,
    createdAt: new Date().toISOString(),
  };
  state.investigators.push(investigator);
  appendAudit(state, {
    actor,
    action: 'INVESTIGATOR_ADDED',
    resourceType: 'investigator',
    resourceId: investigator.id,
    details: { name, title, department, isBoardAuditMember: investigator.isBoardAuditMember, isIndependentExternal: investigator.isIndependentExternal },
  });
  return investigator;
}

function listInvestigators(state) {
  return (state.investigators || []).slice();
}

function evaluateConflicts(state, implicatedPersons = [], implicatedDepartments = []) {
  const rawPersons = Array.isArray(implicatedPersons) ? implicatedPersons : [];
  const rawDepts = Array.isArray(implicatedDepartments) ? implicatedDepartments : [];
  const personTokens = rawPersons.map(normalizeTokenText).filter(Boolean);
  const deptTokens = rawDepts.map(normalizeTokenText).filter(Boolean);

  const recused = [];
  let executiveImplicated = false;
  const execPattern = /\b(ceo|cfo|coo|cto|vp|chief|president|board|general counsel|hr director|compliance officer)\b/i;

  for (const raw of [...rawPersons, ...rawDepts]) {
    if (execPattern.test(String(raw || ''))) {
      executiveImplicated = true;
    }
  }

  for (const inv of state.investigators || []) {
    if (!inv.active) continue;
    const matchReasons = [];
    const invName = normalizeTokenText(inv.name);
    const invEmail = normalizeTokenText(inv.email);
    const invTitle = normalizeTokenText(inv.title);
    const invDept = normalizeTokenText(inv.department);
    const invId = normalizeTokenText(inv.id);
    const invAliases = (inv.aliases || []).map(normalizeTokenText).filter(Boolean);

    for (const p of personTokens) {
      if (
        p === invId ||
        p === invEmail ||
        p === invName ||
        (invName.length >= 4 && p.includes(invName)) ||
        (p.length >= 4 && invName.includes(p)) ||
        (invTitle.length >= 3 && (p === invTitle || p.includes(invTitle) || invTitle.includes(p))) ||
        invAliases.some((al) => al === p || (al.length >= 3 && (p.includes(al) || al.includes(p))))
      ) {
        matchReasons.push(`NAMED_SUBJECT_MATCH:${p}`);
      }
    }

    for (const d of deptTokens) {
      if (!inv.isIndependentExternal && !inv.isBoardAuditMember && invDept && (d === invDept || d.includes(invDept) || invDept.includes(d))) {
        matchReasons.push(`DEPARTMENT_CONFLICT:${d}`);
      }
    }

    if (matchReasons.length > 0) {
      recused.push({
        investigatorId: inv.id,
        apiActorId: inv.apiActorId || inv.id,
        name: inv.name,
        title: inv.title,
        reason: matchReasons.join('; '),
        mode: 'AUTO_ETHICAL_WALL',
        recusedAt: new Date().toISOString(),
      });
    }
  }

  return { recused, executiveImplicated };
}

function pickIndependentHandler(state, recusedList = [], requireBoard = false) {
  const recusedIds = new Set(recusedList.map((r) => r.investigatorId));
  const candidates = (state.investigators || []).filter((i) => i.active && !recusedIds.has(i.id));
  if (requireBoard) {
    const board = candidates.find((c) => c.isBoardAuditMember);
    if (board) return board;
    const external = candidates.find((c) => c.isIndependentExternal);
    if (external) return external;
  }
  const external = candidates.find((c) => c.isIndependentExternal);
  if (external) return external;
  const compliance = candidates.find((c) => !c.isBoardAuditMember);
  return compliance || candidates[0] || null;
}

function isActorRecused(caseObj, actor) {
  if (!caseObj || !Array.isArray(caseObj.recusals) || caseObj.recusals.length === 0) return null;
  if (!actor) return null;
  const actorIds = new Set(
    [
      typeof actor === 'string' ? actor : null,
      actor && actor.id,
      actor && actor.investigatorId,
      actor && actor.name,
    ]
      .filter(Boolean)
      .map((v) => String(v).toLowerCase())
  );
  for (const r of caseObj.recusals) {
    if (
      actorIds.has(String(r.investigatorId || '').toLowerCase()) ||
      actorIds.has(String(r.apiActorId || '').toLowerCase()) ||
      actorIds.has(String(r.name || '').toLowerCase())
    ) {
      return r;
    }
  }
  return null;
}

function assertNotRecused(caseObj, actor) {
  const recusal = isActorRecused(caseObj, actor);
  if (recusal) {
    const err = new Error(
      `Ethical Wall active: ${recusal.name} (${recusal.investigatorId}) is recused from case ${caseObj.caseCode} due to Conflict of Interest (${recusal.reason}).`
    );
    err.status = 403;
    err.code = 'CONFLICT_OF_INTEREST_RECUSED';
    err.recusal = recusal;
    throw err;
  }
}

function declareRecusal(state, caseId, input, actor) {
  const caseObj = state.cases.find((c) => c.id === caseId || c.caseCode === caseId);
  if (!caseObj) {
    const err = new Error(`Case not found: ${caseId}`);
    err.status = 404;
    err.code = 'CASE_NOT_FOUND';
    throw err;
  }
  const investigatorId = String(input.investigatorId || '').trim();
  const reason = String(input.reason || '').trim();
  if (!investigatorId || reason.length < 8) {
    const err = new Error('Manual recusal requires investigatorId and reason (min 8 chars).');
    err.status = 400;
    err.code = 'RECUSAL_INVALID_INPUT';
    throw err;
  }
  const inv = state.investigators.find((i) => i.id === investigatorId);
  if (!inv) {
    const err = new Error(`Investigator not found: ${investigatorId}`);
    err.status = 404;
    err.code = 'INVESTIGATOR_NOT_FOUND';
    throw err;
  }
  if (caseObj.recusals.some((r) => r.investigatorId === inv.id)) {
    const err = new Error(`Investigator ${inv.id} is already recused from ${caseObj.caseCode}.`);
    err.status = 409;
    err.code = 'ALREADY_RECUSED';
    throw err;
  }

  const entry = {
    investigatorId: inv.id,
    apiActorId: inv.apiActorId || inv.id,
    name: inv.name,
    title: inv.title,
    reason,
    mode: 'MANUAL_DECLARATION',
    declaredBy: actorLabel(actor),
    recusedAt: new Date().toISOString(),
  };
  caseObj.recusals.push(entry);

  let reassignedTo = null;
  if (caseObj.assignedInvestigatorId === inv.id) {
    const replacement = pickIndependentHandler(state, caseObj.recusals, caseObj.boardAuditEscalated);
    caseObj.assignedInvestigatorId = replacement ? replacement.id : null;
    reassignedTo = replacement ? replacement.id : null;
  }

  const cert = signCertificate(state, 'WFRC1', {
    caseId: caseObj.id,
    caseCode: caseObj.caseCode,
    recusedInvestigatorId: inv.id,
    recusedTitle: inv.title,
    mode: entry.mode,
    reason,
    reassignedTo,
    declaredBy: actorLabel(actor),
  });
  state.certificates.push(cert);
  caseObj.certificateIds.push(cert.certId);

  appendAudit(state, {
    actor,
    action: 'COI_RECUSAL_DECLARED',
    resourceType: 'case',
    resourceId: caseObj.id,
    details: {
      caseCode: caseObj.caseCode,
      recusedInvestigatorId: inv.id,
      reassignedTo,
      certId: cert.certId,
    },
  });

  return { recusal: entry, reassignedTo, certificate: cert };
}

module.exports = {
  addInvestigator,
  listInvestigators,
  evaluateConflicts,
  pickIndependentHandler,
  isActorRecused,
  assertNotRecused,
  declareRecusal,
};
