import {
  analyzeQueryTerms,
  damerauLevenshtein,
  maxTyposForTerm,
  foldAccents,
  buildHighlightedSnippet
} from './analyzer.js';
import {
  normalizeSearchableAttributes,
  extractFieldText,
  extractFieldValue,
  expandSynonyms
} from './index-engine.js';
import { evaluateQueryRules, computeDocBoostMultiplier } from './rules-engine.js';
import { generateId } from './security.js';

// =========================================================================
// Zero-Eval Structured Filter Expression Parser (Recursive Descent AST)
// Supports: =, !=, >, >=, <, <=, IN [...], AND, OR, NOT, (...)
// =========================================================================
function tokenizeFilter(expr) {
  const s = String(expr || '').trim();
  const tokens = [];
  let i = 0;
  while (i < s.length) {
    if (/\s/.test(s[i])) { i++; continue; }
    if (s[i] === '(' || s[i] === ')' || s[i] === '[' || s[i] === ']' || s[i] === ',') {
      tokens.push({ type: s[i], value: s[i] });
      i++;
      continue;
    }
    if (s.slice(i, i + 2) === '!=' || s.slice(i, i + 2) === '>=' || s.slice(i, i + 2) === '<=') {
      tokens.push({ type: 'OP', value: s.slice(i, i + 2) });
      i += 2;
      continue;
    }
    if (s[i] === '=' || s[i] === '>' || s[i] === '<') {
      tokens.push({ type: 'OP', value: s[i] });
      i++;
      continue;
    }
    if (s[i] === '"' || s[i] === "'") {
      const quote = s[i++];
      let buf = '';
      while (i < s.length && s[i] !== quote) {
        if (s[i] === '\\' && i + 1 < s.length) {
          buf += s[i + 1];
          i += 2;
        } else {
          buf += s[i++];
        }
      }
      if (i >= s.length) throw Object.assign(new Error('Unterminated string in filter'), { statusCode: 400, code: 'INVALID_FILTER' });
      i++; // closing quote
      tokens.push({ type: 'STRING', value: buf });
      continue;
    }
    // Numbers (including negative)
    if (/[0-9]/.test(s[i]) || (s[i] === '-' && /[0-9]/.test(s[i + 1] || ''))) {
      let buf = s[i++];
      while (i < s.length && /[0-9.]/.test(s[i])) buf += s[i++];
      tokens.push({ type: 'NUMBER', value: Number(buf) });
      continue;
    }
    // Identifiers / keywords
    if (/[a-zA-Z0-9_.:-]/.test(s[i])) {
      let buf = '';
      while (i < s.length && /[a-zA-Z0-9_.:-]/.test(s[i])) buf += s[i++];
      const upper = buf.toUpperCase();
      if (upper === 'AND' || upper === 'OR' || upper === 'NOT' || upper === 'IN') {
        tokens.push({ type: upper, value: upper });
      } else if (upper === 'TRUE' || upper === 'FALSE') {
        tokens.push({ type: 'BOOLEAN', value: upper === 'TRUE' });
      } else {
        tokens.push({ type: 'IDENT', value: buf });
      }
      continue;
    }
    throw Object.assign(new Error(`Unexpected character '${s[i]}' in filter expression`), { statusCode: 400, code: 'INVALID_FILTER' });
  }
  return tokens;
}

export function parseFilterExpression(expr) {
  const raw = String(expr || '').trim();
  if (!raw) return null;
  const tokens = tokenizeFilter(raw);
  let pos = 0;

  function peek() { return tokens[pos]; }
  function consume(expectedType = null) {
    const tok = tokens[pos];
    if (!tok || (expectedType && tok.type !== expectedType)) {
      throw Object.assign(new Error(`Filter parse error near '${tok ? tok.value : 'EOF'}'`), { statusCode: 400, code: 'INVALID_FILTER' });
    }
    pos += 1;
    return tok;
  }

  function parseOr() {
    let left = parseAnd();
    while (peek()?.type === 'OR') {
      consume('OR');
      left = { type: 'OR', left, right: parseAnd() };
    }
    return left;
  }

  function parseAnd() {
    let left = parseNot();
    while (peek()?.type === 'AND') {
      consume('AND');
      left = { type: 'AND', left, right: parseNot() };
    }
    return left;
  }

  function parseNot() {
    if (peek()?.type === 'NOT') {
      consume('NOT');
      return { type: 'NOT', node: parseNot() };
    }
    return parsePrimary();
  }

  function parseValue() {
    const tok = consume();
    if (tok.type === 'STRING' || tok.type === 'NUMBER' || tok.type === 'BOOLEAN' || tok.type === 'IDENT') {
      return tok.value;
    }
    throw Object.assign(new Error(`Invalid filter value '${tok.value}'`), { statusCode: 400, code: 'INVALID_FILTER' });
  }

  function parsePrimary() {
    if (peek()?.type === '(') {
      consume('(');
      const inner = parseOr();
      consume(')');
      return inner;
    }
    const fieldTok = consume('IDENT');
    const next = peek();
    if (!next) {
      throw Object.assign(new Error(`Incomplete filter near '${fieldTok.value}'`), { statusCode: 400, code: 'INVALID_FILTER' });
    }
    if (next.type === 'IN') {
      consume('IN');
      consume('[');
      const values = [];
      if (peek()?.type !== ']') {
        values.push(parseValue());
        while (peek()?.type === ',') {
          consume(',');
          values.push(parseValue());
        }
      }
      consume(']');
      return { type: 'CMP', field: fieldTok.value, op: 'IN', value: values };
    }
    const opTok = consume('OP');
    const val = parseValue();
    return { type: 'CMP', field: fieldTok.value, op: opTok.value, value: val };
  }

  const ast = parseOr();
  if (pos < tokens.length) {
    throw Object.assign(new Error(`Unexpected trailing filter token '${tokens[pos].value}'`), { statusCode: 400, code: 'INVALID_FILTER' });
  }
  return ast;
}

function compareScalar(docVal, op, targetVal) {
  if (docVal === undefined || docVal === null) return op === '!=';
  if (Array.isArray(docVal)) {
    if (op === '!=') return docVal.every((item) => compareScalar(item, '!=', targetVal));
    return docVal.some((item) => compareScalar(item, op, targetVal));
  }
  if (op === 'IN') {
    const list = Array.isArray(targetVal) ? targetVal : [targetVal];
    return list.some((v) => compareScalar(docVal, '=', v));
  }
  if (typeof targetVal === 'number' || typeof docVal === 'number') {
    const a = Number(docVal);
    const b = Number(targetVal);
    if (!Number.isNaN(a) && !Number.isNaN(b)) {
      if (op === '=') return a === b;
      if (op === '!=') return a !== b;
      if (op === '>') return a > b;
      if (op === '>=') return a >= b;
      if (op === '<') return a < b;
      if (op === '<=') return a <= b;
    }
  }
  if (typeof targetVal === 'boolean' || typeof docVal === 'boolean') {
    const a = String(docVal).toLowerCase() === 'true';
    const b = String(targetVal).toLowerCase() === 'true';
    if (op === '=') return a === b;
    if (op === '!=') return a !== b;
  }
  const sa = foldAccents(docVal);
  const sb = foldAccents(targetVal);
  if (op === '=') return sa === sb;
  if (op === '!=') return sa !== sb;
  if (op === '>') return sa > sb;
  if (op === '>=') return sa >= sb;
  if (op === '<') return sa < sb;
  if (op === '<=') return sa <= sb;
  return false;
}

export function evaluateFilterAst(ast, doc) {
  if (!ast) return true;
  if (ast.type === 'AND') return evaluateFilterAst(ast.left, doc) && evaluateFilterAst(ast.right, doc);
  if (ast.type === 'OR') return evaluateFilterAst(ast.left, doc) || evaluateFilterAst(ast.right, doc);
  if (ast.type === 'NOT') return !evaluateFilterAst(ast.node, doc);
  if (ast.type === 'CMP') {
    const docVal = extractFieldValue(doc, ast.field);
    return compareScalar(docVal, ast.op, ast.value);
  }
  return true;
}

function buildFilterObjectPredicate(facetFilters) {
  if (!facetFilters || typeof facetFilters !== 'object' || Array.isArray(facetFilters)) return null;
  const entries = Object.entries(facetFilters).filter(([, v]) => v !== undefined && v !== null && v !== '');
  if (entries.length === 0) return null;
  return entries;
}

function matchFacetFilters(doc, entries, excludeField = null) {
  if (!entries) return true;
  for (const [field, expected] of entries) {
    if (excludeField && field === excludeField) continue;
    const docVal = extractFieldValue(doc, field);
    if (Array.isArray(expected)) {
      if (expected.length === 0) continue;
      if (!expected.some((val) => compareScalar(docVal, '=', val))) return false;
    } else if (typeof expected === 'object' && expected !== null) {
      if (expected.min !== undefined && !compareScalar(docVal, '>=', Number(expected.min))) return false;
      if (expected.max !== undefined && !compareScalar(docVal, '<=', Number(expected.max))) return false;
    } else {
      if (!compareScalar(docVal, '=', expected)) return false;
    }
  }
  return true;
}

// =========================================================================
// BM25F + Typo Tolerance + Prefix Matching + Rules + Facets + Analytics
// =========================================================================
function findMatchingVocabTerms(runtime, term, typoConfig, allowPrefix = true) {
  const matches = []; // { vocabTerm, distance, matchKind: 'exact'|'prefix'|'typo' }
  const seen = new Set();

  // 1. Exact hit
  if (runtime.postings.has(term)) {
    matches.push({ vocabTerm: term, distance: 0, matchKind: 'exact' });
    seen.add(term);
  }

  // 2. Prefix hits (for instant search-as-you-type!)
  if (allowPrefix && term.length >= 2) {
    const bucket = runtime.prefixBuckets.get(term.slice(0, 2));
    if (bucket) {
      for (const candidate of bucket) {
        if (!seen.has(candidate) && candidate.startsWith(term)) {
          matches.push({ vocabTerm: candidate, distance: 0.25, matchKind: 'prefix' });
          seen.add(candidate);
        }
      }
    }
  }

  // 3. Damerau-Levenshtein typo tolerance
  const maxDist = maxTyposForTerm(term, typoConfig);
  if (maxDist > 0) {
    for (const candidate of runtime.vocabulary) {
      if (seen.has(candidate)) continue;
      if (Math.abs(candidate.length - term.length) > maxDist) continue;
      const dist = damerauLevenshtein(term, candidate, maxDist);
      if (dist > 0 && dist <= maxDist) {
        matches.push({ vocabTerm: candidate, distance: dist, matchKind: 'typo' });
        seen.add(candidate);
      }
    }
  }

  return matches;
}

export function executeSearch(registry, state, indexName, params = {}, securityContext = {}) {
  const startNs = process.hrtime.bigint();
  const { record, runtime } = registry.getIndex(indexName);
  const settings = record.settings;
  const pk = settings.primaryKey || 'id';

  const rawQuery = String(params.q ?? params.query ?? '').trim();
  const page = Math.max(1, Number(params.page || 1));
  const maxAllowedHits = Number(securityContext.maxHitsPerPage || 100);
  const hitsPerPage = Math.max(1, Math.min(Number(params.hitsPerPage || params.limit || 20), maxAllowedHits));
  const highlightPreTag = String(params.highlightPreTag || '<mark>');
  const highlightPostTag = String(params.highlightPostTag || '</mark>');
  const context = params.ruleContext || null;
  const nowMs = params.nowIso ? Date.parse(params.nowIso) : Date.now();

  // 1. Evaluate Merchandising Rules (if not explicitly disabled)
  const ruleOutcome = params.enableRules === false
    ? { matchedRules: [], effectiveQuery: rawQuery, pins: [], hides: new Set(), boosts: [], addedFilters: [], banners: [] }
    : evaluateQueryRules(record.rules || [], { query: rawQuery, context, nowMs });

  const effectiveQuery = ruleOutcome.effectiveQuery;

  // 2. Parse Filters — Security invariant: forcedFilters are ALWAYS AND-ed and cannot be bypassed!
  const forcedAst = securityContext.forcedFilters ? parseFilterExpression(securityContext.forcedFilters) : null;
  const userAst = params.filter ? parseFilterExpression(params.filter) : null;
  const ruleAsts = ruleOutcome.addedFilters.map((f) => parseFilterExpression(f)).filter(Boolean);
  const facetFilterEntries = buildFilterObjectPredicate(params.facetFilters);

  const passesSecurityAndExprFilters = (doc) => {
    if (forcedAst && !evaluateFilterAst(forcedAst, doc)) return false;
    if (userAst && !evaluateFilterAst(userAst, doc)) return false;
    for (const rAst of ruleAsts) {
      if (!evaluateFilterAst(rAst, doc)) return false;
    }
    return true;
  };

  // 3. Analyze Query + Synonym Expansion
  const queryTerms = analyzeQueryTerms(effectiveQuery, { removeStopwords: true, stem: true });
  const { expandedTerms, matchedSynonyms } = expandSynonyms(effectiveQuery, queryTerms, record.synonyms || []);
  const searchable = normalizeSearchableAttributes(settings.searchableAttributes);
  const fieldWeights = new Map(searchable.map((s) => [s.field, s.weight]));
  const k1 = Number(settings.bm25?.k1 ?? 1.2);
  const b = Number(settings.bm25?.b ?? 0.75);
  const totalDocs = Math.max(1, runtime.docCount);

  // 4. Score Candidate Documents via BM25F
  const scoredCandidates = []; // { doc, docId, score, matchedTerms, typoCount, isPinned }
  const didYouMeanSuggestions = new Map();

  if (queryTerms.length === 0) {
    // Empty query browse/catalog mode: all docs passing filters, ranked by customRanking
    for (const [docId, doc] of Object.entries(record.documents || {})) {
      if (ruleOutcome.hides.has(docId)) continue;
      if (!passesSecurityAndExprFilters(doc)) continue;
      const boost = computeDocBoostMultiplier(doc, ruleOutcome.boosts);
      scoredCandidates.push({
        doc,
        docId,
        score: Number((1.0 * boost).toFixed(4)),
        matchedTerms: [],
        typoCount: 0,
        isPinned: false
      });
    }
  } else {
    // Map query terms (and synonym terms with slightly reduced weight 0.8) to vocab postings
    const queryGroups = [];
    for (let i = 0; i < queryTerms.length; i++) {
      const qt = queryTerms[i];
      const isLastTerm = i === queryTerms.length - 1;
      const rawMatches = findMatchingVocabTerms(runtime, qt.raw, settings.typoTolerance, isLastTerm || qt.raw.length >= 3);
      const stemMatches = qt.stemmed !== qt.raw
        ? findMatchingVocabTerms(runtime, qt.stemmed, { enabled: false }, false)
        : [];

      const mergedMap = new Map();
      for (const m of [...rawMatches, ...stemMatches]) {
        const prev = mergedMap.get(m.vocabTerm);
        if (!prev || m.distance < prev.distance) mergedMap.set(m.vocabTerm, m);
      }
      const matches = [...mergedMap.values()];
      // Track best typo correction for Did-You-Mean
      if (!runtime.postings.has(qt.raw) && matches.length > 0) {
        const bestTypo = matches
          .filter((m) => m.matchKind === 'typo')
          .sort((a, b2) => a.distance - b2.distance || (runtime.postings.get(b2.vocabTerm)?.size || 0) - (runtime.postings.get(a.vocabTerm)?.size || 0))[0];
        if (bestTypo) didYouMeanSuggestions.set(qt.raw, bestTypo.vocabTerm);
      }
      queryGroups.push({ term: qt.raw, weight: 1.0, required: true, matches });
    }

    const baseTermSet = new Set(queryTerms.flatMap((t) => [t.raw, t.stemmed]));
    for (const synTok of expandedTerms) {
      if (baseTermSet.has(synTok)) continue;
      const matches = findMatchingVocabTerms(runtime, synTok, { enabled: false }, false);
      if (matches.length > 0) {
        queryGroups.push({ term: synTok, weight: 0.78, required: false, matches });
      }
    }

    // Aggregate per-doc BM25F score
    const docScoreMap = new Map(); // docId -> { score, matchedQueryCount, matchedTerms: Set, typoCount }
    for (const group of queryGroups) {
      const seenDocForGroup = new Map(); // docId -> best contribution for this query term
      for (const match of group.matches) {
        const postings = runtime.postings.get(match.vocabTerm);
        if (!postings) continue;
        const df = postings.size;
        const idf = Math.log(1 + (totalDocs - df + 0.5) / (df + 0.5));
        const matchPenalty = match.matchKind === 'exact' ? 1.0 : (match.matchKind === 'prefix' ? 0.92 : (match.distance === 1 ? 0.72 : 0.48));

        for (const [docId, posting] of postings.entries()) {
          // BM25F weighted pseudo-term-frequency across fields
          let weightedTf = 0;
          const lengths = runtime.docFieldLengths.get(docId) || {};
          for (const [field, tf] of Object.entries(posting.fields)) {
            const w = fieldWeights.get(field) || 1.0;
            const dl = lengths[field] || 1;
            const avgdl = runtime.fieldAvgLength.get(field) || 1;
            const norm = 1 - b + b * (dl / avgdl);
            weightedTf += (w * tf) / Math.max(0.25, norm);
          }
          const bm25f = idf * ((weightedTf * (k1 + 1)) / (weightedTf + k1));
          const contrib = bm25f * matchPenalty * group.weight;

          const prev = seenDocForGroup.get(docId);
          if (!prev || contrib > prev.contrib) {
            seenDocForGroup.set(docId, {
              contrib,
              matchedTerm: match.vocabTerm,
              typos: match.matchKind === 'typo' ? match.distance : 0
            });
          }
        }
      }

      for (const [docId, best] of seenDocForGroup.entries()) {
        let entry = docScoreMap.get(docId);
        if (!entry) {
          entry = { score: 0, requiredMatched: 0, matchedTerms: new Set(), typoCount: 0 };
          docScoreMap.set(docId, entry);
        }
        entry.score += best.contrib;
        if (group.required) entry.requiredMatched += 1;
        entry.matchedTerms.add(best.matchedTerm);
        entry.typoCount += best.typos;
      }
    }

    const foldedFullQuery = foldAccents(effectiveQuery);
    const minRequired = queryTerms.length <= 2 ? queryTerms.length : Math.ceil(queryTerms.length * 0.65);

    for (const [docId, entry] of docScoreMap.entries()) {
      if (ruleOutcome.hides.has(docId)) continue;
      // Allow single synonym-only match when user searched a synonym term (e.g. "notebook" -> "laptop")
      const allowSynonymOnly = matchedSynonyms.length > 0 && entry.matchedTerms.size > 0;
      if (!allowSynonymOnly && entry.requiredMatched < minRequired && queryTerms.length > 1) continue;

      const doc = record.documents[docId];
      if (!doc || !passesSecurityAndExprFilters(doc)) continue;

      // Exact phrase bonus in top weighted field
      let phraseBonus = 1.0;
      if (foldedFullQuery.length >= 3) {
        const primaryField = searchable[0]?.field || 'title';
        const primaryText = foldAccents(extractFieldText(doc, primaryField));
        if (primaryText === foldedFullQuery) phraseBonus = 1.45;
        else if (primaryText.includes(foldedFullQuery)) phraseBonus = 1.25;
      }

      const coverageFactor = queryTerms.length > 0
        ? 0.6 + 0.4 * Math.min(1, entry.requiredMatched / queryTerms.length)
        : 1.0;
      const boost = computeDocBoostMultiplier(doc, ruleOutcome.boosts);
      const finalScore = entry.score * phraseBonus * coverageFactor * boost;

      scoredCandidates.push({
        doc,
        docId,
        score: Number(finalScore.toFixed(4)),
        matchedTerms: [...entry.matchedTerms],
        typoCount: entry.typoCount,
        isPinned: false
      });
    }
  }

  // 5. Compute Disjunctive Facets & Numeric Ranges BEFORE applying facetFilters
  const facetFields = Array.isArray(params.facets) && params.facets.length > 0
    ? params.facets
    : (settings.facetAttributes || []);
  const facets = {};
  const facetRanges = {};

  for (const field of facetFields) {
    const counts = {};
    let minVal = Infinity;
    let maxVal = -Infinity;
    for (const cand of scoredCandidates) {
      if (!matchFacetFilters(cand.doc, facetFilterEntries, field)) continue;
      const val = extractFieldValue(cand.doc, field);
      if (val === undefined || val === null) continue;
      if (Array.isArray(val)) {
        for (const item of val) {
          const k = String(item);
          counts[k] = (counts[k] || 0) + 1;
        }
      } else if (typeof val === 'number') {
        if (val < minVal) minVal = val;
        if (val > maxVal) maxVal = val;
        const k = String(val);
        counts[k] = (counts[k] || 0) + 1;
      } else {
        const k = String(val);
        counts[k] = (counts[k] || 0) + 1;
      }
    }
    facets[field] = counts;
    if (minVal !== Infinity && maxVal !== -Infinity) {
      facetRanges[field] = { min: minVal, max: maxVal };
    }
  }

  // Always compute numeric ranges for numeric filterable fields like price/rating
  for (const numField of ['price', 'rating']) {
    if (facetRanges[numField]) continue;
    let minVal = Infinity;
    let maxVal = -Infinity;
    for (const cand of scoredCandidates) {
      if (!matchFacetFilters(cand.doc, facetFilterEntries, numField)) continue;
      const v = extractFieldValue(cand.doc, numField);
      if (typeof v === 'number' && Number.isFinite(v)) {
        if (v < minVal) minVal = v;
        if (v > maxVal) maxVal = v;
      }
    }
    if (minVal !== Infinity) facetRanges[numField] = { min: minVal, max: maxVal };
  }

  // 6. Apply Facet Filters
  let filtered = facetFilterEntries
    ? scoredCandidates.filter((cand) => matchFacetFilters(cand.doc, facetFilterEntries, null))
    : [...scoredCandidates];

  // 7. Sort: explicit sort param -> BM25F score -> customRanking tie-breakers
  const sortSpec = params.sort ? String(params.sort).trim() : null;
  filtered.sort((a, b2) => {
    if (sortSpec) {
      const [field, dirRaw] = sortSpec.split(':');
      const dir = dirRaw === 'asc' ? 1 : -1;
      const va = extractFieldValue(a.doc, field);
      const vb = extractFieldValue(b2.doc, field);
      if (va !== vb) {
        if (typeof va === 'number' && typeof vb === 'number') return (va - vb) * dir;
        return String(va ?? '').localeCompare(String(vb ?? '')) * dir;
      }
    }
    if (Math.abs(b2.score - a.score) > 0.0001) return b2.score - a.score;
    for (const cr of settings.customRanking || []) {
      const dir = cr.direction === 'asc' ? 1 : -1;
      const va = Number(extractFieldValue(a.doc, cr.field) ?? 0);
      const vb = Number(extractFieldValue(b2.doc, cr.field) ?? 0);
      if (va !== vb) return (va - vb) * dir;
    }
    return a.docId.localeCompare(b2.docId);
  });

  // 8. Apply Merchandising Pins (Security invariant: pinned docs MUST still pass forcedFilters!)
  if (ruleOutcome.pins.length > 0 && !sortSpec) {
    const pinnedSorted = [...ruleOutcome.pins].sort((a, b2) => a.position - b2.position);
    for (const pin of pinnedSorted) {
      const doc = record.documents[pin.docId];
      if (!doc || ruleOutcome.hides.has(pin.docId)) continue;
      if (!passesSecurityAndExprFilters(doc)) continue;
      if (facetFilterEntries && !matchFacetFilters(doc, facetFilterEntries, null)) continue;

      const existingIdx = filtered.findIndex((c) => c.docId === pin.docId);
      let pinnedEntry;
      if (existingIdx >= 0) {
        pinnedEntry = { ...filtered[existingIdx], isPinned: true, pinnedByRule: pin.ruleId };
        filtered.splice(existingIdx, 1);
      } else {
        pinnedEntry = {
          doc,
          docId: pin.docId,
          score: 999.0,
          matchedTerms: [],
          typoCount: 0,
          isPinned: true,
          pinnedByRule: pin.ruleId
        };
      }
      const targetPos = Math.max(0, Math.min(pin.position, filtered.length));
      filtered.splice(targetPos, 0, pinnedEntry);
    }
  }

  // 9. Distinct deduplication if configured
  if (settings.distinctAttribute) {
    const seenDistinct = new Set();
    filtered = filtered.filter((cand) => {
      const key = extractFieldValue(cand.doc, settings.distinctAttribute);
      if (key === undefined || key === null) return true;
      const sk = String(key);
      if (seenDistinct.has(sk)) return false;
      seenDistinct.add(sk);
      return true;
    });
  }

  // 10. Pagination & Highlighting
  const totalHits = filtered.length;
  const totalPages = Math.max(1, Math.ceil(totalHits / hitsPerPage));
  const offset = (page - 1) * hitsPerPage;
  const pageItems = filtered.slice(offset, offset + hitsPerPage);

  const highlightFields = searchable.slice(0, 4).map((s) => s.field);
  const hits = pageItems.map((item, idx) => {
    const highlightTerms = [...new Set([
      ...queryTerms.map((t) => t.raw),
      ...item.matchedTerms
    ])];
    const _highlight = {};
    for (const hf of highlightFields) {
      const txt = extractFieldText(item.doc, hf);
      if (txt) {
        _highlight[hf] = buildHighlightedSnippet(txt, highlightTerms, {
          preTag: highlightPreTag,
          postTag: highlightPostTag
        });
      }
    }
    return {
      ...item.doc,
      _ranking: {
        position: offset + idx + 1,
        score: item.score,
        typoCount: item.typoCount,
        matchedTerms: item.matchedTerms,
        isPinned: item.isPinned,
        pinnedByRule: item.pinnedByRule || null
      },
      _highlight
    };
  });

  // 11. Did-You-Mean suggestion
  let didYouMean = null;
  if (didYouMeanSuggestions.size > 0) {
    const correctedWords = queryTerms.map((t) => didYouMeanSuggestions.get(t.raw) || t.raw);
    const candidateStr = correctedWords.join(' ');
    if (candidateStr && candidateStr !== foldAccents(rawQuery)) {
      didYouMean = candidateStr;
    }
  }

  const processingTimeMs = Number((Number(process.hrtime.bigint() - startNs) / 1e6).toFixed(3));
  const queryId = generateId('qry');

  // 12. Record Search Analytics (unless analytics: false)
  if (params.analytics !== false) {
    recordSearchTelemetry(state, {
      queryId,
      indexName,
      query: rawQuery,
      effectiveQuery,
      totalHits,
      processingTimeMs,
      matchedRules: ruleOutcome.matchedRules.map((r) => r.id),
      hadTypoCorrection: Boolean(didYouMean),
      timestamp: new Date().toISOString()
    });
  }

  return {
    queryId,
    index: indexName,
    query: rawQuery,
    effectiveQuery,
    hits,
    totalHits,
    page,
    hitsPerPage,
    totalPages,
    processingTimeMs,
    facets,
    facetRanges,
    didYouMean,
    appliedRules: ruleOutcome.matchedRules,
    matchedSynonyms,
    banners: ruleOutcome.banners,
    securityScope: securityContext.forcedFilters ? { forcedFiltersApplied: true } : { forcedFiltersApplied: false }
  };
}

// =========================================================================
// Sub-ms Autocomplete / Typeahead Engine
// =========================================================================
export function executeAutocomplete(registry, state, indexName, params = {}, securityContext = {}) {
  const startNs = process.hrtime.bigint();
  const prefix = foldAccents(String(params.q ?? params.prefix ?? '')).trim();
  const limit = Math.max(1, Math.min(Number(params.limit || 6), 20));
  const { runtime } = registry.getIndex(indexName);

  const suggestions = [];
  if (prefix.length >= 1) {
    const lastWord = prefix.split(/\s+/).pop() || prefix;
    const prefixPrefix = prefix.slice(0, Math.max(0, prefix.length - lastWord.length));
    const candidates = [];

    if (lastWord.length >= 2) {
      const bucket = runtime.prefixBuckets.get(lastWord.slice(0, 2));
      if (bucket) {
        for (const term of bucket) {
          if (term.startsWith(lastWord)) {
            candidates.push({ term, freq: runtime.postings.get(term)?.size || 0 });
          }
        }
      }
    } else {
      for (const term of runtime.vocabulary) {
        if (term.startsWith(lastWord)) {
          candidates.push({ term, freq: runtime.postings.get(term)?.size || 0 });
        }
      }
    }

    candidates.sort((a, b) => b.freq - a.freq || a.term.localeCompare(b.term));
    for (const c of candidates.slice(0, limit)) {
      suggestions.push({
        text: `${prefixPrefix}${c.term}`.trim(),
        term: c.term,
        documentFrequency: c.freq
      });
    }
  }

  const preview = executeSearch(
    registry,
    state,
    indexName,
    { q: prefix, hitsPerPage: limit, analytics: false, filter: params.filter },
    securityContext
  );

  const processingTimeMs = Number((Number(process.hrtime.bigint() - startNs) / 1e6).toFixed(3));
  return {
    index: indexName,
    prefix,
    suggestions,
    topHits: preview.hits,
    banners: preview.banners,
    processingTimeMs
  };
}

// =========================================================================
// Search Analytics, Zero-Result Gaps, Click-Through & Conversion Tracking
// =========================================================================
export function recordSearchTelemetry(state, event) {
  if (!state.analytics) {
    state.analytics = { searches: [], clicks: [], conversions: [] };
  }
  state.analytics.searches.push(event);
  if (state.analytics.searches.length > 5000) {
    state.analytics.searches = state.analytics.searches.slice(-5000);
  }
}

export function recordClickEvent(state, { queryId, indexName, docId, position = 1, userToken = 'anon' }) {
  if (!state.analytics) state.analytics = { searches: [], clicks: [], conversions: [] };
  const ev = {
    id: generateId('clk'),
    queryId: String(queryId || ''),
    indexName: String(indexName || ''),
    docId: String(docId || ''),
    position: Math.max(1, Number(position || 1)),
    userToken: String(userToken || 'anon').slice(0, 80),
    timestamp: new Date().toISOString()
  };
  state.analytics.clicks.push(ev);
  if (state.analytics.clicks.length > 5000) state.analytics.clicks = state.analytics.clicks.slice(-5000);
  return ev;
}

export function recordConversionEvent(state, { queryId, indexName, docId, valueCents = 0, userToken = 'anon' }) {
  if (!state.analytics) state.analytics = { searches: [], clicks: [], conversions: [] };
  const ev = {
    id: generateId('cnv'),
    queryId: String(queryId || ''),
    indexName: String(indexName || ''),
    docId: String(docId || ''),
    valueCents: Math.max(0, Math.round(Number(valueCents || 0))),
    userToken: String(userToken || 'anon').slice(0, 80),
    timestamp: new Date().toISOString()
  };
  state.analytics.conversions.push(ev);
  if (state.analytics.conversions.length > 5000) state.analytics.conversions = state.analytics.conversions.slice(-5000);
  return ev;
}

export function computeSearchAnalytics(state, indexFilter = null) {
  const searches = (state.analytics?.searches || []).filter((s) => !indexFilter || s.indexName === indexFilter);
  const clicks = (state.analytics?.clicks || []).filter((c) => !indexFilter || c.indexName === indexFilter);
  const conversions = (state.analytics?.conversions || []).filter((c) => !indexFilter || c.indexName === indexFilter);

  const totalSearches = searches.length;
  const zeroResultSearches = searches.filter((s) => s.totalHits === 0);
  const zeroResultRatePct = totalSearches > 0 ? Number(((zeroResultSearches.length / totalSearches) * 100).toFixed(2)) : 0;

  const latencies = searches.map((s) => Number(s.processingTimeMs || 0)).sort((a, b) => a - b);
  const avgLatencyMs = latencies.length > 0
    ? Number((latencies.reduce((acc, v) => acc + v, 0) / latencies.length).toFixed(3))
    : 0;
  const p95LatencyMs = latencies.length > 0
    ? latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * 0.95))]
    : 0;

  const clickedQueryIds = new Set(clicks.map((c) => c.queryId).filter(Boolean));
  const convertedQueryIds = new Set(conversions.map((c) => c.queryId).filter(Boolean));
  const ctrPct = totalSearches > 0 ? Number(((clickedQueryIds.size / totalSearches) * 100).toFixed(2)) : 0;
  const conversionRatePct = totalSearches > 0 ? Number(((convertedQueryIds.size / totalSearches) * 100).toFixed(2)) : 0;
  const avgClickPosition = clicks.length > 0
    ? Number((clicks.reduce((acc, c) => acc + Number(c.position || 1), 0) / clicks.length).toFixed(2))
    : 0;
  const attributedRevenueCents = conversions.reduce((acc, c) => acc + Number(c.valueCents || 0), 0);

  // Top queries & zero-result gaps
  const queryMap = new Map();
  const zeroMap = new Map();
  for (const s of searches) {
    const qKey = foldAccents(s.query || '').trim() || '(browse)';
    const cur = queryMap.get(qKey) || { query: s.query || '(browse)', indexName: s.indexName, count: 0, totalHitsSum: 0, zeroCount: 0 };
    cur.count += 1;
    cur.totalHitsSum += Number(s.totalHits || 0);
    if (s.totalHits === 0) cur.zeroCount += 1;
    queryMap.set(qKey, cur);

    if (s.totalHits === 0 && s.query) {
      const zKey = `${s.indexName}::${qKey}`;
      const z = zeroMap.get(zKey) || { query: s.query, indexName: s.indexName, count: 0, lastSeenAt: s.timestamp };
      z.count += 1;
      z.lastSeenAt = s.timestamp;
      zeroMap.set(zKey, z);
    }
  }

  const topQueries = [...queryMap.values()]
    .map((item) => ({
      query: item.query,
      indexName: item.indexName,
      count: item.count,
      avgHits: Number((item.totalHitsSum / item.count).toFixed(1)),
      zeroRatePct: Number(((item.zeroCount / item.count) * 100).toFixed(1))
    }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 15);

  const zeroResultGaps = [...zeroMap.values()]
    .sort((a, b) => b.count - a.count)
    .slice(0, 15);

  let totalDocuments = 0;
  let totalRules = 0;
  let totalSynonyms = 0;
  for (const idx of Object.values(state.indexes || {})) {
    if (indexFilter && idx.name !== indexFilter) continue;
    totalDocuments += Object.keys(idx.documents || {}).length;
    totalRules += (idx.rules || []).length;
    totalSynonyms += (idx.synonyms || []).length;
  }

  return {
    totalSearches,
    zeroResultCount: zeroResultSearches.length,
    zeroResultRatePct,
    avgLatencyMs,
    p95LatencyMs,
    totalClicks: clicks.length,
    totalConversions: conversions.length,
    ctrPct,
    conversionRatePct,
    avgClickPosition,
    attributedRevenueCents,
    totalIndexes: Object.keys(state.indexes || {}).length,
    totalDocuments,
    totalRules,
    totalSynonyms,
    topQueries,
    zeroResultGaps
  };
}
