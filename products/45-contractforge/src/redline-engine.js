'use strict';

const { randomId, sha256Hex, sanitizeObject } = require('./security');
const { analyzeContractRisk } = require('./playbook-engine');

/**
 * Pure-JS bounded LCS line diff engine (zero external dependencies).
 * Produces structured unified hunks with added/removed/unchanged counts.
 */
function computeLineDiff(beforeText = '', afterText = '') {
  const aLines = String(beforeText || '').replace(/\r\n/g, '\n').split('\n');
  const bLines = String(afterText || '').replace(/\r\n/g, '\n').split('\n');

  // Cap DP matrix at 300x300 lines; fallback to fast line-by-line scan for huge docs
  if (aLines.length > 300 || bLines.length > 300) {
    const hunks = [];
    let added = 0;
    let removed = 0;
    let unchanged = 0;
    const maxLen = Math.max(aLines.length, bLines.length);
    for (let i = 0; i < maxLen; i += 1) {
      const a = aLines[i];
      const b = bLines[i];
      if (a === b) {
        unchanged += 1;
        hunks.push({ op: 'equal', text: a ?? '' });
      } else {
        if (a !== undefined) {
          removed += 1;
          hunks.push({ op: 'remove', text: a });
        }
        if (b !== undefined) {
          added += 1;
          hunks.push({ op: 'add', text: b });
        }
      }
    }
    return { added, removed, unchanged, changed: added > 0 || removed > 0, hunks };
  }

  const m = aLines.length;
  const n = bLines.length;
  const dp = Array.from({ length: m + 1 }, () => new Int32Array(n + 1));
  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      if (aLines[i] === bLines[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
  }

  const hunks = [];
  let i = 0;
  let j = 0;
  let added = 0;
  let removed = 0;
  let unchanged = 0;

  while (i < m && j < n) {
    if (aLines[i] === bLines[j]) {
      hunks.push({ op: 'equal', text: aLines[i] });
      unchanged += 1;
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      hunks.push({ op: 'remove', text: aLines[i] });
      removed += 1;
      i += 1;
    } else {
      hunks.push({ op: 'add', text: bLines[j] });
      added += 1;
      j += 1;
    }
  }
  while (i < m) {
    hunks.push({ op: 'remove', text: aLines[i] });
    removed += 1;
    i += 1;
  }
  while (j < n) {
    hunks.push({ op: 'add', text: bLines[j] });
    added += 1;
    j += 1;
  }

  return {
    added,
    removed,
    unchanged,
    changed: added > 0 || removed > 0,
    hunks
  };
}

function addDraftVersion(store, contract, { bodyText, summary = '', author = 'system', source = 'INTERNAL' } = {}) {
  if (!bodyText || typeof bodyText !== 'string') {
    const err = new Error('Contract draft version requires bodyText');
    err.status = 400;
    err.code = 'DRAFT_TEXT_REQUIRED';
    throw err;
  }
  if (!Array.isArray(contract.versions)) contract.versions = [];
  const prev = contract.versions[contract.versions.length - 1] || null;
  const versionNum = prev ? prev.version + 1 : 1;
  const diffFromPrev = prev ? computeLineDiff(prev.bodyText, bodyText) : null;
  const versionRec = {
    version: versionNum,
    bodyText,
    contentSha256: sha256Hex(bodyText),
    summary: String(summary || (versionNum === 1 ? 'Initial draft' : `Revision v${versionNum}`)),
    author,
    source,
    diffSummary: diffFromPrev
      ? { added: diffFromPrev.added, removed: diffFromPrev.removed, unchanged: diffFromPrev.unchanged }
      : { added: bodyText.split('\n').length, removed: 0, unchanged: 0 },
    createdAt: new Date().toISOString()
  };

  contract.versions.push(versionRec);
  contract.currentVersion = versionNum;
  contract.bodyText = bodyText;
  contract.contentSha256 = versionRec.contentSha256;
  contract.updatedAt = new Date().toISOString();

  // Re-evaluate playbook risk score on updated draft
  const analysis = analyzeContractRisk(store, {
    text: bodyText,
    clauses: contract.clauses,
    financials: contract.financials,
    direction: contract.direction
  });
  contract.riskAssessment = analysis;

  // Material text edit invalidates previous legal/finance approvals so sign-off always covers final SHA-256
  if (prev && diffFromPrev && diffFromPrev.changed && Array.isArray(contract.approvals) && contract.approvals.length > 0 && contract.status !== 'EXECUTED') {
    contract.approvals = contract.approvals.map((a) => ({ ...a, supersededByVersion: versionNum }));
  }

  store.appendAudit({
    action: 'contract.version.added',
    actor: author,
    resourceType: 'contract',
    resourceId: contract.id,
    details: {
      version: versionNum,
      source,
      contentSha256: versionRec.contentSha256,
      riskScore: analysis.riskScore,
      riskBand: analysis.riskBand
    }
  });
  store.save();
  return { version: versionRec, diff: diffFromPrev, riskAssessment: analysis };
}

function submitRedlineProposal(store, contract, input, { actorEmail = 'counterparty@external.com', origin = 'COUNTERPARTY_PORTAL' } = {}) {
  const clean = sanitizeObject(input || {});
  if (!clean.clauseType || !clean.proposedText) {
    const err = new Error('Redline proposal requires clauseType and proposedText');
    err.status = 400;
    err.code = 'REDLINE_INVALID';
    throw err;
  }
  if (contract.status === 'EXECUTED' || contract.status === 'TERMINATED') {
    const err = new Error(`Cannot submit redlines on ${contract.status} contract`);
    err.status = 409;
    err.code = 'CONTRACT_LOCKED';
    throw err;
  }

  // Evaluate risk impact of counterparty proposed language immediately
  const clauseEval = analyzeContractRisk(store, {
    clauses: [{ clauseType: clean.clauseType, text: clean.proposedText }],
    direction: contract.direction
  });
  const evaluatedFinding = clauseEval.findings[0] || { tier: 'FALLBACK_APPROVED', riskPoints: 5, recommendedFallback: '' };

  const proposal = {
    id: randomId('red'),
    contractId: contract.id,
    baseVersion: contract.currentVersion || 1,
    clauseType: String(clean.clauseType).toUpperCase(),
    originalText: String(clean.originalText || ''),
    proposedText: String(clean.proposedText),
    rationale: String(clean.rationale || ''),
    submittedBy: actorEmail,
    origin,
    status: 'OPEN', // OPEN | ACCEPTED | REJECTED | COUNTERED
    riskPreview: {
      tier: evaluatedFinding.tier,
      riskPoints: evaluatedFinding.riskPoints,
      recommendedFallback: evaluatedFinding.recommendedFallback
    },
    diff: computeLineDiff(clean.originalText || '', clean.proposedText),
    resolutionNote: null,
    resolvedBy: null,
    resolvedAt: null,
    createdAt: new Date().toISOString()
  };

  store.state.redlineProposals.push(proposal);
  if (contract.status === 'DRAFT' || contract.status === 'IN_REVIEW') {
    contract.status = 'NEGOTIATING';
  }
  contract.updatedAt = new Date().toISOString();

  store.appendAudit({
    action: 'redline.proposal.submitted',
    actor: actorEmail,
    resourceType: 'redline_proposal',
    resourceId: proposal.id,
    details: {
      contractId: contract.id,
      clauseType: proposal.clauseType,
      origin,
      tier: proposal.riskPreview.tier
    }
  });
  store.save();
  return proposal;
}

function resolveRedlineProposal(store, proposalId, { decision, resolutionNote = '', counterText = null, actorEmail = 'legal@company.com' } = {}) {
  const proposal = store.state.redlineProposals.find((p) => p.id === proposalId);
  if (!proposal) {
    const err = new Error('Redline proposal not found');
    err.status = 404;
    err.code = 'REDLINE_NOT_FOUND';
    throw err;
  }
  const norm = String(decision || '').toUpperCase();
  if (!['ACCEPTED', 'REJECTED', 'COUNTERED'].includes(norm)) {
    const err = new Error('Decision must be ACCEPTED, REJECTED, or COUNTERED');
    err.status = 400;
    err.code = 'REDLINE_DECISION_INVALID';
    throw err;
  }

  const contract = store.state.contracts.find((c) => c.id === proposal.contractId);
  if (!contract) {
    const err = new Error('Parent contract not found');
    err.status = 404;
    err.code = 'CONTRACT_NOT_FOUND';
    throw err;
  }

  proposal.status = norm;
  proposal.resolutionNote = String(resolutionNote || '');
  proposal.resolvedBy = actorEmail;
  proposal.resolvedAt = new Date().toISOString();
  if (norm === 'COUNTERED' && counterText) {
    proposal.counterText = String(counterText);
  }

  let newVersion = null;
  if (norm === 'ACCEPTED' || (norm === 'COUNTERED' && counterText)) {
    const appliedText = norm === 'ACCEPTED' ? proposal.proposedText : String(counterText);
    let updatedBody = String(contract.bodyText || '');
    if (proposal.originalText && updatedBody.includes(proposal.originalText)) {
      updatedBody = updatedBody.replace(proposal.originalText, appliedText);
    } else {
      updatedBody = `${updatedBody}\n\n[${proposal.clauseType} Amendment]\n${appliedText}`.trim();
    }

    // Update or append structured clause on contract
    if (!Array.isArray(contract.clauses)) contract.clauses = [];
    const existingClause = contract.clauses.find((cl) => String(cl.clauseType).toUpperCase() === proposal.clauseType);
    if (existingClause) {
      existingClause.text = appliedText;
      delete existingClause.tier; // force fresh deterministic re-evaluation
    } else {
      contract.clauses.push({
        id: randomId('cl'),
        clauseType: proposal.clauseType,
        text: appliedText
      });
    }

    const res = addDraftVersion(store, contract, {
      bodyText: updatedBody,
      summary: `Redline ${norm.toLowerCase()} for ${proposal.clauseType}: ${proposal.resolutionNote || 'applied'}`,
      author: actorEmail,
      source: 'REDLINE_RESOLUTION'
    });
    newVersion = res.version;
  }

  store.appendAudit({
    action: 'redline.proposal.resolved',
    actor: actorEmail,
    resourceType: 'redline_proposal',
    resourceId: proposal.id,
    details: { contractId: contract.id, decision: norm, newVersion: newVersion ? newVersion.version : null }
  });
  store.save();
  return { proposal, contract, newVersion };
}

module.exports = {
  computeLineDiff,
  addDraftVersion,
  submitRedlineProposal,
  resolveRedlineProposal
};
