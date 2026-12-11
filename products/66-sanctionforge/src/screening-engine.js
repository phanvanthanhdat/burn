'use strict';

const { randomId, sha256Hex, stableStringify, actorLabel, signCertificate, appendAudit } = require('./security');
const { checkEmbargoedCountry, matchSubjectAgainstWatchlist, refreshWatchlistMeta } = require('./watchlist-engine');
const { evaluateEntityFiftyPercentRule } = require('./ownership-engine');

function upsertAccount(state, input, actor) {
  const legalName = String(input.legalName || '').trim();
  const country = String(input.country || 'US').trim().toUpperCase();
  if (!legalName) {
    const err = new Error('Account requires legalName.');
    err.status = 400;
    err.code = 'ACCOUNT_INVALID_INPUT';
    throw err;
  }

  const existing = input.id ? state.accounts.find((a) => a.id === input.id) : null;
  const account = {
    id: existing ? existing.id : (input.id || randomId('acc', 5)),
    legalName,
    accountType: String(input.accountType || 'customer').trim().toLowerCase(),
    country,
    ipCountry: input.ipCountry ? String(input.ipCountry).trim().toUpperCase() : country,
    aliases: Array.isArray(input.aliases) ? input.aliases.map((x) => String(x).trim()).filter(Boolean) : [],
    identifiers: Array.isArray(input.identifiers) ? input.identifiers.map((x) => String(x).trim().toUpperCase()).filter(Boolean) : [],
    domains: Array.isArray(input.domains) ? input.domains.map((x) => String(x).trim().toLowerCase()).filter(Boolean) : [],
    wallets: Array.isArray(input.wallets) ? input.wallets.map((x) => String(x).trim().toLowerCase()).filter(Boolean) : [],
    uboEntityId: input.uboEntityId ? String(input.uboEntityId).trim() : null,
    contactEmail: input.contactEmail ? String(input.contactEmail).trim().toLowerCase() : null,
    annualContractValueCents: Number.isInteger(input.annualContractValueCents) ? input.annualContractValueCents : 0,
    internalLegalNotes: input.internalLegalNotes ? String(input.internalLegalNotes) : '',
    screeningStatus: existing ? existing.screeningStatus : 'UNSCREENED',
    lastScreenedAt: existing ? existing.lastScreenedAt : null,
    lastListVersionSha256: existing ? existing.lastListVersionSha256 : null,
    lastCertificateId: existing ? existing.lastCertificateId : null,
    updatedAt: new Date().toISOString(),
    updatedBy: actorLabel(actor),
  };

  if (existing) {
    Object.assign(existing, account);
  } else {
    state.accounts.push(account);
  }

  appendAudit(state, {
    actor,
    action: existing ? 'ACCOUNT_UPDATED' : 'ACCOUNT_CREATED',
    resourceType: 'account',
    resourceId: account.id,
    details: { legalName: account.legalName, country: account.country, uboEntityId: account.uboEntityId },
  });
  return account;
}

function isSuppressedFalsePositive(state, accountId, watchlistEntryId, listVersionSha256) {
  return state.falsePositiveAllowlist.find(
    (s) =>
      s.active !== false &&
      s.accountId === accountId &&
      s.watchlistEntryId === watchlistEntryId &&
      s.listVersionSha256 === listVersionSha256
  );
}

function screenSubject(state, input, actor) {
  if (!state.watchlistMeta || !state.watchlistMeta.listVersionSha256) {
    refreshWatchlistMeta(state);
  }
  const listVersionSha256 = state.watchlistMeta.listVersionSha256;
  const threshold = Number.isFinite(Number(input.threshold)) ? Number(input.threshold) : 78;

  let account = null;
  if (input.accountId) {
    account = state.accounts.find((a) => a.id === input.accountId);
    if (!account) {
      const err = new Error(`Account not found: ${input.accountId}`);
      err.status = 404;
      err.code = 'ACCOUNT_NOT_FOUND';
      throw err;
    }
  }

  const subject = account
    ? {
        accountId: account.id,
        name: account.legalName,
        country: account.country,
        ipCountry: account.ipCountry,
        aliases: account.aliases,
        identifiers: account.identifiers,
        domains: account.domains,
        wallets: account.wallets,
        uboEntityId: account.uboEntityId,
      }
    : {
        accountId: null,
        name: String(input.name || '').trim(),
        country: String(input.country || 'US').trim().toUpperCase(),
        ipCountry: input.ipCountry ? String(input.ipCountry).trim().toUpperCase() : null,
        aliases: Array.isArray(input.aliases) ? input.aliases : [],
        identifiers: Array.isArray(input.identifiers) ? input.identifiers : [],
        domains: Array.isArray(input.domains) ? input.domains : [],
        wallets: Array.isArray(input.wallets) ? input.wallets : [],
        uboEntityId: input.uboEntityId || null,
      };

  if (!subject.name) {
    const err = new Error('Screening requires subject name or accountId.');
    err.status = 400;
    err.code = 'SCREENING_INVALID_INPUT';
    throw err;
  }

  const countryEmbargo = checkEmbargoedCountry(subject.country);
  const ipEmbargo = subject.ipCountry ? checkEmbargoedCountry(subject.ipCountry) : null;

  let uboEval = null;
  if (subject.uboEntityId) {
    const exists = state.uboEntities.find((e) => e.id === subject.uboEntityId);
    if (exists) {
      uboEval = evaluateEntityFiftyPercentRule(state, subject.uboEntityId);
    }
  }

  const rawMatches = matchSubjectAgainstWatchlist(state, subject, threshold);
  const activeMatches = [];
  const suppressedMatches = [];

  for (const m of rawMatches) {
    const sup = subject.accountId
      ? isSuppressedFalsePositive(state, subject.accountId, m.watchlistEntryId, listVersionSha256)
      : null;
    if (sup) {
      suppressedMatches.push({ ...m, suppressedByCaseId: sup.caseId, suppressedAt: sup.createdAt });
    } else {
      activeMatches.push(m);
    }
  }

  const createdHits = [];
  for (const m of activeMatches) {
    const existingOpen = state.hits.find(
      (h) =>
        h.accountId === subject.accountId &&
        h.watchlistEntryId === m.watchlistEntryId &&
        (h.status === 'OPEN' || h.status === 'TRUE_MATCH_BLOCKED')
    );
    if (!existingOpen) {
      const hit = {
        id: randomId('hit', 5),
        accountId: subject.accountId,
        subjectName: subject.name,
        watchlistEntryId: m.watchlistEntryId,
        listSource: m.listSource,
        program: m.program,
        watchlistPrimaryName: m.primaryName,
        matchedAlias: m.matchedAlias,
        score: m.score,
        signals: m.signals,
        listVersionSha256,
        status: 'OPEN',
        requiresDualControl: m.score >= 85,
        proposedResolution: null,
        proposedBy: null,
        proposedReason: null,
        resolvedBy: null,
        resolvedAt: null,
        resolutionCertId: null,
        createdAt: new Date().toISOString(),
        createdBy: actorLabel(actor),
      };
      state.hits.push(hit);
      createdHits.push(hit);
    } else {
      createdHits.push(existingOpen);
    }
  }

  let verdict = 'CLEAR';
  const blockReasons = [];
  if (countryEmbargo) {
    verdict = 'BLOCKED_EMBARGO';
    blockReasons.push(`EMBARGOED_COUNTRY:${countryEmbargo.code} (${countryEmbargo.regime})`);
  }
  if (ipEmbargo) {
    verdict = 'BLOCKED_EMBARGO';
    blockReasons.push(`EMBARGOED_IP_GEO:${ipEmbargo.code} (${ipEmbargo.regime})`);
  }
  if (uboEval && uboEval.isBlocked) {
    verdict = 'BLOCKED_50_PERCENT_RULE';
    blockReasons.push(`OFAC_50_PERCENT_RULE:${uboEval.effectiveBlockedBps}bps`);
  }
  if (activeMatches.length > 0 && verdict === 'CLEAR') {
    const hasConfirmed = createdHits.some((h) => h.status === 'TRUE_MATCH_BLOCKED');
    verdict = hasConfirmed ? 'BLOCKED_CONFIRMED_MATCH' : 'REVIEW_REQUIRED';
    blockReasons.push(`WATCHLIST_HITS:${activeMatches.length}`);
  }

  const subjectHash = sha256Hex(stableStringify({
    accountId: subject.accountId,
    name: subject.name,
    country: subject.country,
    ipCountry: subject.ipCountry,
    identifiers: subject.identifiers,
  }));

  const screeningRecord = {
    id: randomId('scr', 5),
    accountId: subject.accountId,
    subjectName: subject.name,
    country: subject.country,
    ipCountry: subject.ipCountry,
    subjectHash,
    listVersionSha256,
    threshold,
    verdict,
    blockReasons,
    embargoHit: countryEmbargo || ipEmbargo || null,
    uboStatus: uboEval ? uboEval.status : 'NOT_LINKED',
    uboBlockedBps: uboEval ? uboEval.effectiveBlockedBps : 0,
    activeMatchCount: activeMatches.length,
    suppressedMatchCount: suppressedMatches.length,
    matches: activeMatches,
    suppressedMatches,
    hitIds: createdHits.map((h) => h.id),
    screenedAt: new Date().toISOString(),
    screenedBy: actorLabel(actor),
  };

  const cert = signCertificate(state, 'SFSC1', {
    screeningId: screeningRecord.id,
    accountId: screeningRecord.accountId,
    subjectHash,
    country: subject.country,
    listVersionSha256,
    verdict,
    activeMatchCount: activeMatches.length,
    uboBlockedBps: screeningRecord.uboBlockedBps,
  });
  screeningRecord.certificate = cert;
  state.certificates[cert.certId] = cert;
  state.screenings.push(screeningRecord);

  if (account) {
    account.screeningStatus = verdict;
    account.lastScreenedAt = screeningRecord.screenedAt;
    account.lastListVersionSha256 = listVersionSha256;
    account.lastCertificateId = cert.certId;
  }

  appendAudit(state, {
    actor,
    action: 'SANCTIONS_SCREENING_EXECUTED',
    resourceType: 'screening',
    resourceId: screeningRecord.id,
    details: {
      accountId: subject.accountId,
      subjectName: subject.name,
      verdict,
      activeMatchCount: activeMatches.length,
      suppressedMatchCount: suppressedMatches.length,
      certId: cert.certId,
    },
  });

  return screeningRecord;
}

function rescreenAllAccounts(state, actor) {
  const results = [];
  for (const acc of state.accounts) {
    results.push(screenSubject(state, { accountId: acc.id }, actor));
  }
  appendAudit(state, {
    actor,
    action: 'DELTA_WATCHLIST_RESCREEN_COMPLETED',
    resourceType: 'watchlist',
    resourceId: state.watchlistMeta.listVersionSha256,
    details: {
      accountsScreened: results.length,
      flaggedCount: results.filter((r) => r.verdict !== 'CLEAR').length,
    },
  });
  return {
    listVersionSha256: state.watchlistMeta.listVersionSha256,
    accountsScreened: results.length,
    flaggedCount: results.filter((r) => r.verdict !== 'CLEAR').length,
    results,
  };
}

function proposeHitResolution(state, hitId, input, actor) {
  const hit = state.hits.find((h) => h.id === hitId);
  if (!hit) {
    const err = new Error(`Screening hit not found: ${hitId}`);
    err.status = 404;
    err.code = 'HIT_NOT_FOUND';
    throw err;
  }
  const decision = String(input.decision || '').trim().toUpperCase();
  if (decision !== 'FALSE_POSITIVE_CLEARED' && decision !== 'TRUE_MATCH_BLOCKED') {
    const err = new Error('Hit decision must be FALSE_POSITIVE_CLEARED or TRUE_MATCH_BLOCKED.');
    err.status = 400;
    err.code = 'INVALID_HIT_DECISION';
    throw err;
  }
  const reason = String(input.reason || '').trim();
  if (reason.length < 10) {
    const err = new Error('Hit resolution requires documented compliance rationale (min 10 chars).');
    err.status = 400;
    err.code = 'RATIONALE_REQUIRED';
    throw err;
  }

  hit.proposedResolution = decision;
  hit.proposedReason = reason;
  hit.proposedBy = actorLabel(actor);
  hit.proposedAt = new Date().toISOString();
  hit.status = 'PENDING_APPROVAL';

  appendAudit(state, {
    actor,
    action: 'HIT_RESOLUTION_PROPOSED',
    resourceType: 'screening_hit',
    resourceId: hit.id,
    details: { decision, score: hit.score, requiresDualControl: hit.requiresDualControl },
  });
  return hit;
}

function finalizeHitResolution(state, hitId, input, actor) {
  const hit = state.hits.find((h) => h.id === hitId);
  if (!hit) {
    const err = new Error(`Screening hit not found: ${hitId}`);
    err.status = 404;
    err.code = 'HIT_NOT_FOUND';
    throw err;
  }

  const approver = actorLabel(actor);
  const decision = String(input.decision || hit.proposedResolution || '').trim().toUpperCase();
  if (decision !== 'FALSE_POSITIVE_CLEARED' && decision !== 'TRUE_MATCH_BLOCKED') {
    const err = new Error('Hit decision must be FALSE_POSITIVE_CLEARED or TRUE_MATCH_BLOCKED.');
    err.status = 400;
    err.code = 'INVALID_HIT_DECISION';
    throw err;
  }

  // Strict Dual-Control Separation of Duties for high-confidence hits (score >= 85)
  if (hit.requiresDualControl) {
    if (!hit.proposedBy) {
      const err = new Error('High-score hit (>=85) requires analyst proposal before CCO/Admin final approval.');
      err.status = 409;
      err.code = 'PROPOSAL_REQUIRED_FOR_SOD';
      throw err;
    }
    if (hit.proposedBy === approver) {
      const err = new Error('Strict Separation of Duties: proposer cannot self-approve high-score hit resolution.');
      err.status = 409;
      err.code = 'SELF_APPROVAL_FORBIDDEN';
      throw err;
    }
  }

  const reason = String(input.reason || hit.proposedReason || '').trim();
  if (reason.length < 10) {
    const err = new Error('Finalizing hit resolution requires documented rationale (min 10 chars).');
    err.status = 400;
    err.code = 'RATIONALE_REQUIRED';
    throw err;
  }

  hit.status = decision;
  hit.resolvedBy = approver;
  hit.resolvedReason = reason;
  hit.resolvedAt = new Date().toISOString();

  const cert = signCertificate(state, 'SFCL1', {
    hitId: hit.id,
    accountId: hit.accountId,
    watchlistEntryId: hit.watchlistEntryId,
    listVersionSha256: hit.listVersionSha256,
    score: hit.score,
    decision,
    proposedBy: hit.proposedBy || approver,
    approvedBy: approver,
  });
  hit.resolutionCertId = cert.certId;
  hit.certificate = cert;
  state.certificates[cert.certId] = cert;

  // Bind false-positive allowlist entry strictly to listVersionSha256
  if (decision === 'FALSE_POSITIVE_CLEARED' && hit.accountId) {
    state.falsePositiveAllowlist.push({
      id: randomId('fpa', 5),
      accountId: hit.accountId,
      watchlistEntryId: hit.watchlistEntryId,
      listVersionSha256: hit.listVersionSha256,
      caseId: hit.id,
      certId: cert.certId,
      active: true,
      createdAt: hit.resolvedAt,
      approvedBy: approver,
    });
  }

  // Recompute account screening status if linked
  if (hit.accountId) {
    const acc = state.accounts.find((a) => a.id === hit.accountId);
    if (acc) {
      const accHits = state.hits.filter((h) => h.accountId === acc.id);
      if (accHits.some((h) => h.status === 'TRUE_MATCH_BLOCKED')) {
        acc.screeningStatus = 'BLOCKED_CONFIRMED_MATCH';
      } else if (accHits.some((h) => h.status === 'OPEN' || h.status === 'PENDING_APPROVAL')) {
        acc.screeningStatus = 'REVIEW_REQUIRED';
      } else {
        const embargo = checkEmbargoedCountry(acc.country) || checkEmbargoedCountry(acc.ipCountry);
        let uboBlocked = false;
        if (acc.uboEntityId) {
          const ent = state.uboEntities.find((e) => e.id === acc.uboEntityId);
          if (ent) uboBlocked = evaluateEntityFiftyPercentRule(state, acc.uboEntityId).isBlocked;
        }
        acc.screeningStatus = embargo
          ? 'BLOCKED_EMBARGO'
          : uboBlocked
            ? 'BLOCKED_50_PERCENT_RULE'
            : 'CLEAR';
      }
    }
  }

  appendAudit(state, {
    actor,
    action: 'HIT_RESOLUTION_FINALIZED',
    resourceType: 'screening_hit',
    resourceId: hit.id,
    details: { decision, approvedBy: approver, certId: cert.certId, listVersionSha256: hit.listVersionSha256 },
  });

  return hit;
}

module.exports = {
  upsertAccount,
  screenSubject,
  rescreenAllAccounts,
  proposeHitResolution,
  finalizeHitResolution,
};
