'use strict';

const { randomId, sanitizeObject } = require('./security');

const STOP_WORDS = new Set([
  'a', 'an', 'the', 'is', 'are', 'was', 'were', 'be', 'been', 'being',
  'do', 'does', 'did', 'you', 'your', 'we', 'our', 'they', 'their', 'it', 'its',
  'of', 'in', 'on', 'at', 'to', 'for', 'with', 'by', 'from', 'as', 'or', 'and',
  'that', 'this', 'these', 'those', 'have', 'has', 'had', 'can', 'will', 'how',
  'what', 'when', 'where', 'which', 'who', 'if', 'any', 'all', 'please', 'describe',
  'explain', 'provide', 'details', 'regarding', 'about', 'into', 'within'
]);

const SYNONYM_GROUPS = [
  ['encryption', 'encrypt', 'encrypted', 'aes', 'tls', 'kms', 'cipher', 'cryptographic'],
  ['mfa', '2fa', 'multifactor', 'totp', 'sso', 'saml', 'oidc', 'authentication'],
  ['pentest', 'penetration', 'vulnerability', 'vuln', 'scan', 'owasp', 'dast', 'sast'],
  ['backup', 'backups', 'recovery', 'rpo', 'rto', 'disaster', 'dr', 'continuity', 'failover'],
  ['incident', 'breach', 'notification', 'response', 'irp', 'compromise'],
  ['rbac', 'access', 'privilege', 'least', 'permissions', 'authorization', 'provisioning', 'offboarding'],
  ['gdpr', 'privacy', 'dsar', 'erasure', 'deletion', 'retention', 'pii', 'dpa', 'subprocessor'],
  ['logging', 'audit', 'siem', 'monitoring', 'logs', 'tamper', 'immutable'],
  ['soc2', 'iso27001', 'certification', 'audit', 'compliance', 'attestation'],
  ['sdlc', 'code', 'review', 'ci', 'cd', 'deployment', 'dependency', 'sbom'],
  ['background', 'screening', 'training', 'awareness', 'employee', 'onboarding', 'personnel'],
  ['isolation', 'tenant', 'multitenant', 'segregation', 'separation']
];

const SYNONYM_MAP = new Map();
for (const group of SYNONYM_GROUPS) {
  const canonical = group[0];
  for (const term of group) {
    SYNONYM_MAP.set(term, canonical);
  }
}

function stemToken(tok) {
  if (tok.length <= 3) return tok;
  if (tok.endsWith('ing') && tok.length > 5) return tok.slice(0, -3);
  if (tok.endsWith('ies') && tok.length > 5) return `${tok.slice(0, -3)}y`;
  if (tok.endsWith('ed') && tok.length > 4) return tok.slice(0, -2);
  if (tok.endsWith('s') && !tok.endsWith('ss') && tok.length > 4) return tok.slice(0, -1);
  return tok;
}

function tokenize(text) {
  const raw = String(text || '')
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
  if (!raw) return [];
  const words = raw.split(/\s+/);
  const tokens = [];
  for (const w of words) {
    if (!w || STOP_WORDS.has(w)) continue;
    const stemmed = stemToken(w);
    tokens.push(stemmed);
    const syn = SYNONYM_MAP.get(w) || SYNONYM_MAP.get(stemmed);
    if (syn && syn !== stemmed) {
      tokens.push(`syn_${syn}`);
    }
  }
  return tokens;
}

function buildBigrams(tokens) {
  const set = new Set();
  for (let i = 0; i < tokens.length - 1; i += 1) {
    if (!tokens[i].startsWith('syn_') && !tokens[i + 1].startsWith('syn_')) {
      set.add(`${tokens[i]}_${tokens[i + 1]}`);
    }
  }
  return set;
}

function createAnswerBankEntry(state, workspaceId, input = {}, actor = 'security_officer') {
  const clean = sanitizeObject(input);
  const question = String(clean.question || '').trim();
  const answer = String(clean.answer || '').trim();
  if (!question || !answer) {
    throw Object.assign(new Error('Question and answer are required'), { statusCode: 400, code: 'INVALID_ANSWER_ENTRY' });
  }
  const now = new Date().toISOString();
  const entry = {
    id: randomId('qa'),
    workspaceId,
    category: String(clean.category || 'General Security').trim(),
    question,
    answer,
    shortAnswer: String(clean.shortAnswer || 'Yes').trim(),
    frameworks: Array.isArray(clean.frameworks)
      ? clean.frameworks.map((f) => String(f).trim()).filter(Boolean)
      : ['SIG Lite', 'CAIQ v4'],
    tags: Array.isArray(clean.tags)
      ? clean.tags.map((t) => String(t).trim().toLowerCase()).filter(Boolean)
      : [],
    linkedControlCodes: Array.isArray(clean.linkedControlCodes)
      ? clean.linkedControlCodes.map((c) => String(c).trim().toUpperCase()).filter(Boolean)
      : [],
    owner: String(clean.owner || actor || 'Security Team').trim(),
    internalSmeNote: String(clean.internalSmeNote || '').trim(),
    lastVerifiedAt: clean.lastVerifiedAt || now,
    usageCount: 0,
    createdAt: now,
    updatedAt: now
  };
  state.answerBank.push(entry);
  return entry;
}

function updateAnswerBankEntry(state, workspaceId, entryId, input = {}) {
  const entry = (state.answerBank || []).find((e) => e.id === entryId && e.workspaceId === workspaceId);
  if (!entry) {
    throw Object.assign(new Error('Answer bank entry not found'), { statusCode: 404, code: 'ANSWER_NOT_FOUND' });
  }
  const clean = sanitizeObject(input);
  if (clean.category !== undefined) entry.category = String(clean.category).trim() || entry.category;
  if (clean.question !== undefined) entry.question = String(clean.question).trim() || entry.question;
  if (clean.answer !== undefined) entry.answer = String(clean.answer).trim() || entry.answer;
  if (clean.shortAnswer !== undefined) entry.shortAnswer = String(clean.shortAnswer).trim();
  if (Array.isArray(clean.frameworks)) entry.frameworks = clean.frameworks.map((f) => String(f).trim()).filter(Boolean);
  if (Array.isArray(clean.tags)) entry.tags = clean.tags.map((t) => String(t).trim().toLowerCase()).filter(Boolean);
  if (Array.isArray(clean.linkedControlCodes)) {
    entry.linkedControlCodes = clean.linkedControlCodes.map((c) => String(c).trim().toUpperCase()).filter(Boolean);
  }
  if (clean.owner !== undefined) entry.owner = String(clean.owner).trim();
  if (clean.internalSmeNote !== undefined) entry.internalSmeNote = String(clean.internalSmeNote || '').trim();
  if (clean.lastVerifiedAt !== undefined) entry.lastVerifiedAt = clean.lastVerifiedAt;
  entry.updatedAt = new Date().toISOString();
  return entry;
}

function searchAnswerBank(entries, queryText, limit = 5) {
  const queryTokens = tokenize(queryText);
  if (queryTokens.length === 0 || !entries || entries.length === 0) return [];

  const uniqueQueryTokens = Array.from(new Set(queryTokens));
  const queryBigrams = buildBigrams(queryTokens);

  const docs = entries.map((entry) => {
    const qTokens = tokenize(`${entry.question} ${entry.category} ${(entry.tags || []).join(' ')}`);
    const aTokens = tokenize(entry.answer);
    const combined = [...qTokens, ...qTokens, ...aTokens];
    const tf = new Map();
    for (const t of combined) {
      tf.set(t, (tf.get(t) || 0) + 1);
    }
    return {
      entry,
      tf,
      len: Math.max(1, combined.length),
      qSet: new Set(qTokens),
      bigrams: buildBigrams(qTokens)
    };
  });

  const N = docs.length;
  const avgLen = docs.reduce((acc, d) => acc + d.len, 0) / N;
  const df = new Map();
  for (const t of uniqueQueryTokens) {
    let count = 0;
    for (const d of docs) {
      if (d.tf.has(t)) count += 1;
    }
    df.set(t, count);
  }

  const k1 = 1.4;
  const b = 0.72;
  const scored = [];

  for (const doc of docs) {
    let bm25 = 0;
    let matchedCore = 0;
    let totalCore = 0;

    for (const t of uniqueQueryTokens) {
      const isSyn = t.startsWith('syn_');
      if (!isSyn) totalCore += 1;
      const freq = doc.tf.get(t) || 0;
      if (freq > 0) {
        if (!isSyn) matchedCore += 1;
        const docFreq = df.get(t) || 0;
        const idf = Math.log(1 + (N - docFreq + 0.5) / (docFreq + 0.5));
        const num = freq * (k1 + 1);
        const den = freq + k1 * (1 - b + b * (doc.len / avgLen));
        bm25 += idf * (num / den) * (isSyn ? 0.85 : 1.0);
      }
    }

    let bigramMatches = 0;
    for (const bg of queryBigrams) {
      if (doc.bigrams.has(bg)) bigramMatches += 1;
    }

    const coreCoverage = totalCore > 0 ? matchedCore / totalCore : 0;
    const synMatches = uniqueQueryTokens.filter((t) => t.startsWith('syn_') && doc.tf.has(t)).length;
    const synTotal = uniqueQueryTokens.filter((t) => t.startsWith('syn_')).length;
    const synCoverage = synTotal > 0 ? synMatches / synTotal : 0;

    if (bm25 <= 0 && synMatches === 0) continue;

    // Calibrated confidence score 0.00..0.99 combining BM25, lexical recall, synonym alignment & bigram boost
    const normBm25 = 1 - Math.exp(-bm25 / 3.2);
    const bigramBonus = queryBigrams.size > 0 ? (bigramMatches / queryBigrams.size) * 0.14 : 0;
    const rawConf = normBm25 * 0.48 + coreCoverage * 0.34 + synCoverage * 0.18 + bigramBonus;
    const confidence = Math.min(0.99, Math.max(0.05, Number(rawConf.toFixed(3))));
    const tier = confidence >= 0.65 ? 'high' : confidence >= 0.35 ? 'medium' : 'needs_review';

    scored.push({
      entry: doc.entry,
      bm25Score: Number(bm25.toFixed(3)),
      confidence,
      tier,
      matchedTerms: matchedCore,
      synonymMatches: synMatches
    });
  }

  scored.sort((a, b2) => b2.confidence - a.confidence || b2.bm25Score - a.bm25Score);
  return scored.slice(0, Math.max(1, Number(limit) || 5));
}

function parseQuestionnaireCsv(csvText) {
  const text = String(csvText || '').replace(/^\uFEFF/, '').trim();
  if (!text) return [];
  const rows = [];
  let row = [];
  let cell = '';
  let inQuotes = false;

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    const next = text[i + 1];
    if (inQuotes) {
      if (ch === '"' && next === '"') {
        cell += '"';
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        cell += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(cell.trim());
      cell = '';
    } else if (ch === '\n') {
      row.push(cell.trim());
      if (row.some((c) => c.length > 0)) rows.push(row);
      row = [];
      cell = '';
    } else if (ch === '\r') {
      // ignore CR
    } else {
      cell += ch;
    }
  }
  row.push(cell.trim());
  if (row.some((c) => c.length > 0)) rows.push(row);
  if (rows.length === 0) return [];

  const header = rows[0].map((h) => h.toLowerCase());
  const hasHeader = header.some((h) => h.includes('question') || h.includes('section') || h.includes('id'));
  const startIdx = hasHeader ? 1 : 0;

  const idIdx = hasHeader ? header.findIndex((h) => h === 'id' || h === 'questionid' || h === 'ref' || h === 'code') : -1;
  const secIdx = hasHeader ? header.findIndex((h) => h.includes('section') || h.includes('category') || h.includes('domain')) : -1;
  const qIdx = hasHeader ? header.findIndex((h) => h.includes('question') || h.includes('prompt')) : 0;

  const items = [];
  for (let i = startIdx; i < rows.length; i += 1) {
    const cols = rows[i];
    const qText = cols[qIdx >= 0 ? qIdx : 0] || '';
    if (!qText) continue;
    items.push({
      refCode: (idIdx >= 0 && cols[idIdx]) ? cols[idIdx] : `Q-${items.length + 1}`,
      section: (secIdx >= 0 && cols[secIdx]) ? cols[secIdx] : 'General',
      question: qText
    });
  }
  return items;
}

function createQuestionnaireProject(state, workspaceId, input = {}, actor = 'security_officer') {
  const clean = sanitizeObject(input);
  const title = String(clean.title || '').trim();
  const buyerCompany = String(clean.buyerCompany || '').trim();
  if (!title || !buyerCompany) {
    throw Object.assign(new Error('Questionnaire title and buyerCompany are required'), {
      statusCode: 400,
      code: 'INVALID_QUESTIONNAIRE'
    });
  }

  let rawItems = [];
  if (Array.isArray(clean.items) && clean.items.length > 0) {
    rawItems = clean.items.map((item, idx) => ({
      refCode: String(item.refCode || `Q-${idx + 1}`).trim(),
      section: String(item.section || 'General').trim(),
      question: String(item.question || '').trim()
    })).filter((i) => i.question);
  } else if (typeof clean.csv === 'string' && clean.csv.trim()) {
    rawItems = parseQuestionnaireCsv(clean.csv);
  }

  if (rawItems.length === 0) {
    throw Object.assign(new Error('Provide at least one questionnaire item via items[] or csv'), {
      statusCode: 400,
      code: 'EMPTY_QUESTIONNAIRE'
    });
  }

  const now = new Date().toISOString();
  const project = {
    id: randomId('qst'),
    workspaceId,
    title,
    framework: String(clean.framework || 'SIG Lite').trim(),
    buyerCompany,
    buyerContactEmail: String(clean.buyerContactEmail || '').trim().toLowerCase() || null,
    dealValueCents: Math.max(0, Math.round(Number(clean.dealValueCents) || 0)),
    status: 'draft',
    owner: String(clean.owner || actor || 'Security Team').trim(),
    items: rawItems.map((it) => ({
      id: randomId('qi'),
      refCode: it.refCode,
      section: it.section,
      question: it.question,
      shortAnswer: '',
      answer: '',
      confidence: 0,
      matchTier: 'unanswered',
      matchedBankId: null,
      linkedControlCodes: [],
      reviewStatus: 'pending',
      reviewedBy: null,
      reviewedAt: null
    })),
    stats: {
      total: rawItems.length,
      autoFilled: 0,
      highConfidence: 0,
      mediumConfidence: 0,
      needsReview: rawItems.length,
      approved: 0,
      coveragePct: 0,
      estimatedMinutesSaved: 0
    },
    createdAt: now,
    updatedAt: now
  };

  state.questionnaires.push(project);
  if (clean.autoFill !== false) {
    runQuestionnaireAutoFill(state, workspaceId, project.id);
  }
  return project;
}

function recomputeProjectStats(project) {
  const total = project.items.length;
  const autoFilled = project.items.filter((i) => i.answer && i.answer.length > 0).length;
  const highConfidence = project.items.filter((i) => i.matchTier === 'high').length;
  const mediumConfidence = project.items.filter((i) => i.matchTier === 'medium').length;
  const approved = project.items.filter((i) => i.reviewStatus === 'approved').length;
  const needsReview = total - approved;
  const coveragePct = total > 0 ? Math.round((autoFilled / total) * 100) : 0;
  // Industry benchmark: ~8 minutes saved per auto-filled enterprise questionnaire row
  const estimatedMinutesSaved = highConfidence * 8 + mediumConfidence * 5;
  project.stats = {
    total,
    autoFilled,
    highConfidence,
    mediumConfidence,
    needsReview,
    approved,
    coveragePct,
    estimatedMinutesSaved
  };
  if (total > 0 && approved === total) {
    project.status = 'completed';
  } else if (autoFilled > 0 && project.status === 'draft') {
    project.status = 'in_review';
  }
  return project.stats;
}

function runQuestionnaireAutoFill(state, workspaceId, projectId, { minConfidence = 0.35, overwriteApproved = false } = {}) {
  const project = (state.questionnaires || []).find((q) => q.id === projectId && q.workspaceId === workspaceId);
  if (!project) {
    throw Object.assign(new Error('Questionnaire project not found'), { statusCode: 404, code: 'QUESTIONNAIRE_NOT_FOUND' });
  }
  const bank = (state.answerBank || []).filter((e) => e.workspaceId === workspaceId);
  const threshold = Math.max(0.1, Math.min(0.95, Number(minConfidence) || 0.35));

  for (const item of project.items) {
    if (item.reviewStatus === 'approved' && !overwriteApproved) continue;
    const matches = searchAnswerBank(bank, `${item.section} ${item.question}`, 3);
    const best = matches[0];
    if (best && best.confidence >= threshold) {
      item.shortAnswer = best.entry.shortAnswer || 'Yes';
      item.answer = best.entry.answer;
      item.confidence = best.confidence;
      item.matchTier = best.tier;
      item.matchedBankId = best.entry.id;
      item.linkedControlCodes = [...(best.entry.linkedControlCodes || [])];
      item.reviewStatus = best.tier === 'high' ? 'auto_matched' : 'needs_review';
      best.entry.usageCount = (best.entry.usageCount || 0) + 1;
    } else {
      item.confidence = best ? best.confidence : 0;
      item.matchTier = 'needs_review';
      item.matchedBankId = null;
      item.reviewStatus = 'needs_review';
    }
  }

  recomputeProjectStats(project);
  project.updatedAt = new Date().toISOString();
  return project;
}

function updateQuestionnaireItem(state, workspaceId, projectId, itemId, input = {}, actor = 'security_officer') {
  const project = (state.questionnaires || []).find((q) => q.id === projectId && q.workspaceId === workspaceId);
  if (!project) {
    throw Object.assign(new Error('Questionnaire project not found'), { statusCode: 404, code: 'QUESTIONNAIRE_NOT_FOUND' });
  }
  const item = project.items.find((i) => i.id === itemId);
  if (!item) {
    throw Object.assign(new Error('Questionnaire item not found'), { statusCode: 404, code: 'QUESTIONNAIRE_ITEM_NOT_FOUND' });
  }
  const clean = sanitizeObject(input);
  if (clean.shortAnswer !== undefined) item.shortAnswer = String(clean.shortAnswer).trim();
  if (clean.answer !== undefined) item.answer = String(clean.answer).trim();
  if (Array.isArray(clean.linkedControlCodes)) {
    item.linkedControlCodes = clean.linkedControlCodes.map((c) => String(c).trim().toUpperCase()).filter(Boolean);
  }
  if (clean.reviewStatus !== undefined && ['pending', 'auto_matched', 'needs_review', 'approved'].includes(clean.reviewStatus)) {
    item.reviewStatus = clean.reviewStatus;
    if (clean.reviewStatus === 'approved') {
      item.reviewedBy = actor;
      item.reviewedAt = new Date().toISOString();
    }
  }
  recomputeProjectStats(project);
  project.updatedAt = new Date().toISOString();
  return { project, item };
}

function approveAllMatchedItems(state, workspaceId, projectId, actor = 'security_officer') {
  const project = (state.questionnaires || []).find((q) => q.id === projectId && q.workspaceId === workspaceId);
  if (!project) {
    throw Object.assign(new Error('Questionnaire project not found'), { statusCode: 404, code: 'QUESTIONNAIRE_NOT_FOUND' });
  }
  const now = new Date().toISOString();
  let approvedCount = 0;
  for (const item of project.items) {
    if (item.answer && item.answer.trim().length > 0 && item.reviewStatus !== 'approved') {
      item.reviewStatus = 'approved';
      item.reviewedBy = actor;
      item.reviewedAt = now;
      approvedCount += 1;
    }
  }
  recomputeProjectStats(project);
  project.updatedAt = now;
  return { project, approvedCount };
}

function toBuyerSafeQuestionnaire(project) {
  return {
    id: project.id,
    title: project.title,
    framework: project.framework,
    buyerCompany: project.buyerCompany,
    status: project.status,
    stats: {
      total: project.stats.total,
      answered: project.stats.autoFilled,
      approved: project.stats.approved,
      coveragePct: project.stats.coveragePct
    },
    items: project.items.map((i) => ({
      refCode: i.refCode,
      section: i.section,
      question: i.question,
      shortAnswer: i.shortAnswer,
      answer: i.answer,
      linkedControlCodes: i.linkedControlCodes,
      reviewStatus: i.reviewStatus
    })),
    updatedAt: project.updatedAt
  };
}

module.exports = {
  tokenize,
  createAnswerBankEntry,
  updateAnswerBankEntry,
  searchAnswerBank,
  parseQuestionnaireCsv,
  createQuestionnaireProject,
  runQuestionnaireAutoFill,
  updateQuestionnaireItem,
  approveAllMatchedItems,
  toBuyerSafeQuestionnaire
};
