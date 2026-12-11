import { parseFilterExpression, evaluateFilterAst, collectFilterFields, getFieldValue, combineFilters } from './filter-parser.js';
import { normalizeText, expandQueryWithSynonyms, evaluateMerchandisingRules, computeBoostMultiplier } from './merchandising-engine.js';
import { randomId } from './security.js';

const DEFAULT_STOP_WORDS = new Set([
  'a', 'an', 'and', 'are', 'as', 'at', 'be', 'by', 'for', 'from',
  'in', 'is', 'it', 'of', 'on', 'or', 'that', 'the', 'to', 'with'
]);

/**
 * Lightweight deterministic English suffix stemmer (safe, fast, zero dependencies).
 */
export function stemToken(token) {
  if (token.length <= 3) return token;
  if (token.endsWith('ies') && token.length > 4) return token.slice(0, -3) + 'y';
  if (token.endsWith('ing') && token.length > 5) return token.slice(0, -3);
  if (token.endsWith('ed') && token.length > 4) return token.slice(0, -2);
  if (token.endsWith('es') && token.length > 4 && /(s|x|z|ch|sh)es$/.test(token)) return token.slice(0, -2);
  if (token.endsWith('s') && !token.endsWith('ss') && token.length > 3) return token.slice(0, -1);
  return token;
}

/**
 * Tokenize any string into normalized folded tokens.
 */
export function tokenizeText(text, stopWords = null) {
  const norm = normalizeText(text);
  if (!norm) return [];
  const rawTokens = norm.split(' ').filter(Boolean);
  if (!stopWords || stopWords.size === 0) return rawTokens;
  return rawTokens.filter((t) => !stopWords.has(t));
}

/**
 * Optimal String Alignment (Damerau-Levenshtein) distance with fast early-exit bound `maxDist`.
 * Supports adjacent transpositions (e.g. "algroia" <-> "algolia" = distance 1).
 */
export function damerauLevenshtein(a, b, maxDist = 2) {
  if (a === b) return 0;
  const la = a.length;
  const lb = b.length;
  if (Math.abs(la - lb) > maxDist) return maxDist + 1;
  if (la === 0) return lb;
  if (lb === 0) return la;

  const dp = Array.from({ length: la + 1 }, () => new Int16Array(lb + 1));
  for (let i = 0; i <= la; i++) dp[i][0] = i;
  for (let j = 0; j <= lb; j++) dp[0][j] = j;

  for (let i = 1; i <= la; i++) {
    let rowMin = maxDist + 1;
    for (let j = 1; j <= lb; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let val = Math.min(
        dp[i - 1][j] + 1,      // deletion
        dp[i][j - 1] + 1,      // insertion
        dp[i - 1][j - 1] + cost // substitution
      );
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        val = Math.min(val, dp[i - 2][j - 2] + 1); // transposition
      }
      dp[i][j] = val;
      if (val < rowMin) rowMin = val;
    }
    if (rowMin > maxDist) return maxDist + 1;
  }
  return dp[la][lb];
}

export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * XSS-safe highlight & snippet cropper: escapes document text first, then wraps matched tokens.
 */
export function highlightText(rawText, matchedTermsSet, { preTag = '<mark>', postTag = '</mark>', cropLength = 220 } = {}) {
  if (typeof rawText !== 'string') return '';
  if (!matchedTermsSet || matchedTermsSet.size === 0) {
    const plain = rawText.length > cropLength ? `${rawText.slice(0, cropLength)}...` : rawText;
    return escapeHtml(plain);
  }

  // Split preserving separators so original casing and diacritics remain intact
  const parts = rawText.split(/([\p{L}\p{N}]+)/u);
  let firstMatchIdx = -1;
  const rendered = [];

  for (let i = 0; i < parts.length; i++) {
    const part = parts[i];
    if (!part) continue;
    const norm = normalizeText(part);
    const stemmed = stemToken(norm);
    let isHit = false;
    if (norm) {
      if (matchedTermsSet.has(norm) || matchedTermsSet.has(stemmed)) {
        isHit = true;
      } else {
        for (const mt of matchedTermsSet) {
          if (mt.length >= 3 && (norm.startsWith(mt) || (norm.length >= 4 && damerauLevenshtein(norm, mt, 1) <= 1))) {
            isHit = true;
            break;
          }
        }
      }
    }
    if (isHit) {
      if (firstMatchIdx === -1) firstMatchIdx = rendered.join('').length;
      rendered.push(`${preTag}${escapeHtml(part)}${postTag}`);
    } else {
      rendered.push(escapeHtml(part));
    }
  }

  const full = rendered.join('');
  if (rawText.length <= cropLength) return full;

  // Smart crop around first match while avoiding cutting inside tags
  if (firstMatchIdx > Math.floor(cropLength / 2)) {
    const startChar = Math.max(0, firstMatchIdx - 60);
    // Walk back to space boundary outside tags
    let safeStart = full.indexOf(' ', startChar);
    if (safeStart === -1 || safeStart > firstMatchIdx) safeStart = 0;
    const slice = full.slice(safeStart).trim();
    if (slice.length > cropLength + 60) {
      const cut = slice.lastIndexOf(' ', cropLength + 40);
      return `...${cut > 20 ? slice.slice(0, cut) : slice.slice(0, cropLength)}...`;
    }
    return safeStart > 0 ? `...${slice}` : slice;
  }
  const cut = full.lastIndexOf(' ', cropLength + 40);
  return `${cut > 20 ? full.slice(0, cut) : full.slice(0, cropLength)}...`;
}

function defaultSettings(overrides = {}) {
  return {
    searchableAttributes: overrides.searchableAttributes || [
      { field: 'title', weight: 4.0 },
      { field: 'name', weight: 4.0 },
      { field: 'sku', weight: 5.0 },
      { field: 'tags', weight: 2.5 },
      { field: 'category', weight: 2.0 },
      { field: 'description', weight: 1.2 },
      { field: 'body', weight: 1.0 }
    ],
    filterableAttributes: overrides.filterableAttributes || ['category', 'brand', 'tags', 'inStock', 'price', 'tenantId', 'status', 'tier'],
    sortableAttributes: overrides.sortableAttributes || ['price', 'rating', 'popularity', 'updatedAt'],
    displayedAttributes: overrides.displayedAttributes || ['*'],
    unretrievableAttributes: overrides.unretrievableAttributes || [],
    rankingRules: overrides.rankingRules || [],
    stopWords: overrides.stopWords || Array.from(DEFAULT_STOP_WORDS),
    bm25: {
      k1: Number(overrides.bm25?.k1) || 1.2,
      b: overrides.bm25?.b != null ? Number(overrides.bm25.b) : 0.75
    },
    typoTolerance: {
      enabled: overrides.typoTolerance?.enabled !== false,
      minWordSizeFor1Typo: Number(overrides.typoTolerance?.minWordSizeFor1Typo) || 4,
      minWordSizeFor2Typos: Number(overrides.typoTolerance?.minWordSizeFor2Typos) || 8,
      disableOnAttributes: Array.isArray(overrides.typoTolerance?.disableOnAttributes)
        ? overrides.typoTolerance.disableOnAttributes
        : ['sku']
    }
  };
}

/**
 * In-memory inverted index for a single SearchForge index with fast BM25F + prefix + typo lookup.
 */
class InvertedIndex {
  constructor(record) {
    this.record = record; // { name, description, settings, documents: { [id]: doc }, synonyms: [], rules: [], createdAt, updatedAt }
    this.rebuild();
  }

  rebuild() {
    const docs = this.record.documents || {};
    this.docIds = Object.keys(docs);
    this.docCount = this.docIds.length;
    this.stopWordSet = new Set((this.record.settings.stopWords || []).map(normalizeText));

    // field -> total token count across all docs
    this.fieldTotalLen = new Map();
    this.fieldAvgLen = new Map();
    // docId -> Map(field -> length)
    this.docFieldLengths = new Map();
    // term -> Map(docId -> Map(field -> tf))
    this.postings = new Map();
    // stem -> Set(original indexed terms)
    this.stemToTerms = new Map();
    // vocabulary array for prefix / typo scan
    this.vocabulary = [];
    // prefix 2-char bucket -> Set(terms) for fast typo/prefix narrowing
    this.prefixBuckets = new Map();

    const searchable = this.record.settings.searchableAttributes || [];
    for (const sa of searchable) {
      this.fieldTotalLen.set(sa.field, 0);
    }

    for (const docId of this.docIds) {
      const doc = docs[docId];
      const fieldLens = new Map();
      this.docFieldLengths.set(docId, fieldLens);

      for (const sa of searchable) {
        const field = sa.field;
        const rawVal = getFieldValue(doc, field);
        if (rawVal == null) continue;
        const text = Array.isArray(rawVal) ? rawVal.join(' ') : String(rawVal);
        const tokens = tokenizeText(text, this.stopWordSet);
        fieldLens.set(field, tokens.length);
        this.fieldTotalLen.set(field, (this.fieldTotalLen.get(field) || 0) + tokens.length);

        for (const tok of tokens) {
          let termDocs = this.postings.get(tok);
          if (!termDocs) {
            termDocs = new Map();
            this.postings.set(tok, termDocs);
          }
          let docFields = termDocs.get(docId);
          if (!docFields) {
            docFields = new Map();
            termDocs.set(docId, docFields);
          }
          docFields.set(field, (docFields.get(field) || 0) + 1);

          const st = stemToken(tok);
          let stSet = this.stemToTerms.get(st);
          if (!stSet) {
            stSet = new Set();
            this.stemToTerms.set(st, stSet);
          }
          stSet.add(tok);
        }
      }
    }

    for (const sa of searchable) {
      const total = this.fieldTotalLen.get(sa.field) || 0;
      this.fieldAvgLen.set(sa.field, this.docCount > 0 ? Math.max(1, total / this.docCount) : 1);
    }

    this.vocabulary = Array.from(this.postings.keys()).sort();
    for (const term of this.vocabulary) {
      const p1 = term[0] || '';
      if (!this.prefixBuckets.has(p1)) this.prefixBuckets.set(p1, []);
      this.prefixBuckets.get(p1).push(term);
    }
  }

  /**
   * Expand a query token into candidate indexed terms with match quality weight:
   *  - Exact match: 1.0
   *  - Stem match: 0.92
   *  - Prefix match (autocomplete / search-as-you-type): 0.85
   *  - Typo match (Damerau-Levenshtein d=1): 0.65, (d=2): 0.42
   */
  resolveCandidateTerms(qTerm, isLastToken = false) {
    const results = new Map(); // indexedTerm -> { weight, matchType, editDistance }
    const tt = this.record.settings.typoTolerance || {};

    if (this.postings.has(qTerm)) {
      results.set(qTerm, { weight: 1.0, matchType: 'exact', editDistance: 0 });
    }

    // Stem expansion
    const st = stemToken(qTerm);
    const stemMatches = this.stemToTerms.get(st);
    if (stemMatches) {
      for (const t of stemMatches) {
        if (!results.has(t)) {
          results.set(t, { weight: 0.92, matchType: 'stem', editDistance: 0 });
        }
      }
    }

    // Prefix expansion (always for last token >= 2 chars, or any token >= 3 chars)
    if (qTerm.length >= (isLastToken ? 2 : 3)) {
      const bucket = this.prefixBuckets.get(qTerm[0]) || [];
      let prefixCount = 0;
      for (const term of bucket) {
        if (term.startsWith(qTerm) && !results.has(term)) {
          results.set(term, { weight: isLastToken ? 0.88 : 0.8, matchType: 'prefix', editDistance: 0 });
          prefixCount++;
          if (prefixCount >= 25) break;
        }
      }
    }

    // Damerau-Levenshtein Typo Tolerance
    if (tt.enabled !== false && qTerm.length >= (tt.minWordSizeFor1Typo || 4)) {
      const maxDist = qTerm.length >= (tt.minWordSizeFor2Typos || 8) ? 2 : 1;
      // Search vocabulary with length within maxDist
      for (const term of this.vocabulary) {
        if (results.has(term)) continue;
        if (Math.abs(term.length - qTerm.length) > maxDist) continue;
        const d = damerauLevenshtein(qTerm, term, maxDist);
        if (d <= maxDist) {
          results.set(term, {
            weight: d === 1 ? 0.65 : 0.42,
            matchType: 'typo',
            editDistance: d
          });
        }
      }
    }

    return results;
  }
}

export class SearchEngine {
  constructor(state) {
    this.state = state;
    if (!this.state.indices) this.state.indices = {};
    this.compiled = new Map();
    for (const name of Object.keys(this.state.indices)) {
      this.compiled.set(name, new InvertedIndex(this.state.indices[name]));
    }
  }

  createIndex({ name, description = '', settings = {} }) {
    const cleanName = String(name || '').trim().toLowerCase();
    if (!/^[a-z0-9][a-z0-9_-]{1,62}$/.test(cleanName)) {
      const err = new Error('Index name must be 2-63 chars lowercase alphanumeric, hyphen, or underscore');
      err.statusCode = 400;
      throw err;
    }
    if (this.state.indices[cleanName]) {
      const err = new Error(`Index '${cleanName}' already exists`);
      err.statusCode = 409;
      throw err;
    }
    const now = new Date().toISOString();
    const record = {
      name: cleanName,
      description: String(description || ''),
      settings: defaultSettings(settings),
      documents: {},
      synonyms: [],
      rules: [],
      createdAt: now,
      updatedAt: now
    };
    this.state.indices[cleanName] = record;
    this.compiled.set(cleanName, new InvertedIndex(record));
    return this.getIndexSummary(cleanName);
  }

  getIndex(name) {
    const rec = this.state.indices[name];
    if (!rec) {
      const err = new Error(`Index '${name}' not found`);
      err.statusCode = 404;
      throw err;
    }
    return rec;
  }

  getIndexSummary(name) {
    const rec = this.getIndex(name);
    const inv = this.compiled.get(name);
    return {
      name: rec.name,
      description: rec.description,
      documentCount: Object.keys(rec.documents || {}).length,
      vocabularySize: inv ? inv.vocabulary.length : 0,
      synonymCount: (rec.synonyms || []).length,
      ruleCount: (rec.rules || []).length,
      settings: rec.settings,
      createdAt: rec.createdAt,
      updatedAt: rec.updatedAt
    };
  }

  listIndices() {
    return Object.keys(this.state.indices).map((name) => this.getIndexSummary(name));
  }

  updateSettings(name, patch = {}) {
    const rec = this.getIndex(name);
    const cur = rec.settings;
    rec.settings = defaultSettings({
      ...cur,
      ...patch,
      bm25: { ...cur.bm25, ...(patch.bm25 || {}) },
      typoTolerance: { ...cur.typoTolerance, ...(patch.typoTolerance || {}) }
    });
    rec.updatedAt = new Date().toISOString();
    this.compiled.set(name, new InvertedIndex(rec));
    return this.getIndexSummary(name);
  }

  deleteIndex(name) {
    this.getIndex(name);
    delete this.state.indices[name];
    this.compiled.delete(name);
    return { deleted: true, name };
  }

  upsertDocuments(name, docs, { primaryKey = 'objectID' } = {}) {
    const rec = this.getIndex(name);
    const list = Array.isArray(docs) ? docs : [docs];
    if (list.length === 0) return { upserted: 0, ids: [] };
    if (list.length > 5000) {
      const err = new Error('Batch size limit exceeded (max 5000 documents per request)');
      err.statusCode = 400;
      throw err;
    }

    const ids = [];
    for (const raw of list) {
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        const err = new Error('Each document must be a JSON object');
        err.statusCode = 400;
        throw err;
      }
      const id = String(raw[primaryKey] ?? raw.objectID ?? raw.id ?? randomId('doc', 6));
      const cleanDoc = { ...raw, objectID: id };
      rec.documents[id] = cleanDoc;
      ids.push(id);
    }
    rec.updatedAt = new Date().toISOString();
    this.compiled.set(name, new InvertedIndex(rec));
    return { upserted: ids.length, ids, documentCount: Object.keys(rec.documents).length };
  }

  patchDocument(name, objectID, patch) {
    const rec = this.getIndex(name);
    const id = String(objectID);
    const existing = rec.documents[id];
    if (!existing) {
      const err = new Error(`Document '${id}' not found in index '${name}'`);
      err.statusCode = 404;
      throw err;
    }
    rec.documents[id] = { ...existing, ...patch, objectID: id };
    rec.updatedAt = new Date().toISOString();
    this.compiled.set(name, new InvertedIndex(rec));
    return rec.documents[id];
  }

  getDocument(name, objectID, { stripUnretrievable = false } = {}) {
    const rec = this.getIndex(name);
    const doc = rec.documents[String(objectID)];
    if (!doc) {
      const err = new Error(`Document '${objectID}' not found in index '${name}'`);
      err.statusCode = 404;
      throw err;
    }
    return stripUnretrievable ? this.projectDocument(rec, doc, null) : { ...doc };
  }

  deleteDocument(name, objectID) {
    const rec = this.getIndex(name);
    const id = String(objectID);
    if (!rec.documents[id]) {
      const err = new Error(`Document '${id}' not found`);
      err.statusCode = 404;
      throw err;
    }
    delete rec.documents[id];
    rec.updatedAt = new Date().toISOString();
    this.compiled.set(name, new InvertedIndex(rec));
    return { deleted: true, objectID: id };
  }

  deleteByFilter(name, filterStr) {
    const rec = this.getIndex(name);
    const ast = parseFilterExpression(filterStr);
    if (!ast) {
      const err = new Error('Filter expression is required');
      err.statusCode = 400;
      throw err;
    }
    const deletedIds = [];
    for (const [id, doc] of Object.entries(rec.documents)) {
      if (evaluateFilterAst(ast, doc)) {
        delete rec.documents[id];
        deletedIds.push(id);
      }
    }
    if (deletedIds.length > 0) {
      rec.updatedAt = new Date().toISOString();
      this.compiled.set(name, new InvertedIndex(rec));
    }
    return { deletedCount: deletedIds.length, deletedIds };
  }

  clearIndex(name) {
    const rec = this.getIndex(name);
    const prev = Object.keys(rec.documents).length;
    rec.documents = {};
    rec.updatedAt = new Date().toISOString();
    this.compiled.set(name, new InvertedIndex(rec));
    return { cleared: prev };
  }

  // --- Synonyms CRUD ---
  listSynonyms(name) {
    return this.getIndex(name).synonyms || [];
  }

  upsertSynonym(name, payload) {
    const rec = this.getIndex(name);
    const id = payload.id || randomId('syn', 6);
    const type = payload.type === 'oneway' ? 'oneway' : 'twoway';
    const synonyms = Array.isArray(payload.synonyms)
      ? payload.synonyms.map((s) => String(s).trim()).filter(Boolean)
      : [];
    if (type === 'twoway' && synonyms.length < 2) {
      const err = new Error('Two-way synonym requires at least 2 terms');
      err.statusCode = 400;
      throw err;
    }
    if (type === 'oneway' && (!payload.input || synonyms.length < 1)) {
      const err = new Error('One-way synonym requires input and at least 1 target synonym');
      err.statusCode = 400;
      throw err;
    }
    const synObj = {
      id,
      type,
      input: type === 'oneway' ? String(payload.input).trim() : null,
      synonyms,
      enabled: payload.enabled !== false,
      updatedAt: new Date().toISOString()
    };
    const idx = rec.synonyms.findIndex((s) => s.id === id);
    if (idx >= 0) rec.synonyms[idx] = synObj;
    else rec.synonyms.push(synObj);
    rec.updatedAt = new Date().toISOString();
    return synObj;
  }

  deleteSynonym(name, synId) {
    const rec = this.getIndex(name);
    const before = rec.synonyms.length;
    rec.synonyms = rec.synonyms.filter((s) => s.id !== synId);
    if (rec.synonyms.length === before) {
      const err = new Error(`Synonym '${synId}' not found`);
      err.statusCode = 404;
      throw err;
    }
    rec.updatedAt = new Date().toISOString();
    return { deleted: true, id: synId };
  }

  // --- Merchandising Rules CRUD ---
  listRules(name) {
    return this.getIndex(name).rules || [];
  }

  upsertRule(name, payload) {
    const rec = this.getIndex(name);
    const id = payload.id || randomId('rule', 6);
    const rule = {
      id,
      name: String(payload.name || 'Merchandising Rule').trim(),
      enabled: payload.enabled !== false,
      priority: Number(payload.priority) || 10,
      activeFrom: payload.activeFrom || null,
      activeUntil: payload.activeUntil || null,
      condition: {
        anchoring: payload.condition?.anchoring || 'contains',
        pattern: payload.condition?.pattern ?? '',
        context: payload.condition?.context || null
      },
      consequence: {
        pin: Array.isArray(payload.consequence?.pin) ? payload.consequence.pin : [],
        hide: Array.isArray(payload.consequence?.hide) ? payload.consequence.hide : [],
        boostFilters: Array.isArray(payload.consequence?.boostFilters) ? payload.consequence.boostFilters : [],
        banner: payload.consequence?.banner || null,
        redirect: payload.consequence?.redirect || null,
        replaceQuery: payload.consequence?.replaceQuery || null
      },
      updatedAt: new Date().toISOString()
    };
    // Validate any boostFilters syntax eagerly
    for (const bf of rule.consequence.boostFilters) {
      if (bf?.filter) parseFilterExpression(bf.filter);
    }
    const idx = rec.rules.findIndex((r) => r.id === id);
    if (idx >= 0) rec.rules[idx] = rule;
    else rec.rules.push(rule);
    rec.updatedAt = new Date().toISOString();
    return rule;
  }

  deleteRule(name, ruleId) {
    const rec = this.getIndex(name);
    const before = rec.rules.length;
    rec.rules = rec.rules.filter((r) => r.id !== ruleId);
    if (rec.rules.length === before) {
      const err = new Error(`Rule '${ruleId}' not found`);
      err.statusCode = 404;
      throw err;
    }
    rec.updatedAt = new Date().toISOString();
    return { deleted: true, id: ruleId };
  }

  /**
   * Project document respecting `unretrievableAttributes` (strict zero-leakage) and `attributesToRetrieve`.
   */
  projectDocument(rec, doc, attributesToRetrieve = null) {
    const blocked = new Set(rec.settings.unretrievableAttributes || []);
    const displayed = rec.settings.displayedAttributes || ['*'];
    const allowAll = displayed.includes('*');
    const reqSet = Array.isArray(attributesToRetrieve) && attributesToRetrieve.length > 0 && !attributesToRetrieve.includes('*')
      ? new Set(attributesToRetrieve)
      : null;

    const out = {};
    for (const [k, v] of Object.entries(doc)) {
      if (k !== 'objectID' && blocked.has(k)) continue;
      if (k !== 'objectID' && !allowAll && !displayed.includes(k)) continue;
      if (k !== 'objectID' && reqSet && !reqSet.has(k)) continue;
      out[k] = v;
    }
    out.objectID = doc.objectID;
    return out;
  }

  /**
   * Execute full BM25F + Typo Tolerance + Synonyms + Filters + Facets + Merchandising Search!
   */
  search(name, params = {}, securityContext = {}) {
    const t0 = performance.now();
    const rec = this.getIndex(name);
    const inv = this.compiled.get(name) || new InvertedIndex(rec);
    const rawQuery = String(params.q ?? params.query ?? '').trim();
    const page = Math.max(0, Number(params.page) || 0);
    const hitsPerPage = Math.max(1, Math.min(100, Number(params.hitsPerPage ?? params.limit) || 20));
    const explainAllowed = Boolean(params.explain && securityContext.allowExplain !== false);
    const nowMs = params.nowMs ? Number(params.nowMs) : Date.now();

    // 1. Evaluate Merchandising Rules
    const merch = evaluateMerchandisingRules(rec.rules || [], {
      query: rawQuery,
      context: params.ruleContexts || params.context || [],
      nowMs
    });

    const effectiveQuery = merch.rewrittenQuery != null ? merch.rewrittenQuery : rawQuery;

    // 2. Parse & Enforce Security-Injected Tenant Filter + Caller Filter
    const combinedFilterStr = combineFilters(securityContext.restrictFilter || '', params.filter || '');
    let filterAst = null;
    if (combinedFilterStr) {
      filterAst = parseFilterExpression(combinedFilterStr);
      // Enforce filterableAttributes whitelist for caller-supplied filter fields
      if (params.filter && Array.isArray(rec.settings.filterableAttributes) && rec.settings.filterableAttributes.length > 0) {
        const callerAst = parseFilterExpression(params.filter);
        const callerFields = collectFilterFields(callerAst);
        const allowedSet = new Set(rec.settings.filterableAttributes);
        for (const f of callerFields) {
          if (!allowedSet.has(f)) {
            const err = new Error(`Attribute '${f}' is not configured in filterableAttributes`);
            err.statusCode = 400;
            throw err;
          }
        }
      }
    }

    // 3. Tokenize & Expand with Synonyms
    const qTokens = tokenizeText(effectiveQuery, inv.stopWordSet);
    const expandedMap = expandQueryWithSynonyms(qTokens, rec.synonyms || []);

    // 4. Score Candidate Documents via BM25F
    const searchable = rec.settings.searchableAttributes || [];
    const fieldWeightMap = new Map(searchable.map((s) => [s.field, Number(s.weight) || 1.0]));
    const disableTypoFields = new Set(rec.settings.typoTolerance?.disableOnAttributes || []);
    const k1 = rec.settings.bm25?.k1 ?? 1.2;
    const b = rec.settings.bm25?.b ?? 0.75;
    const N = Math.max(1, inv.docCount);

    // docId -> { score, matchedTerms: Set, exactMatches, typoCount, fieldHits: {}, boosts: [] }
    const scored = new Map();
    const matchedTermsGlobal = new Set();

    if (qTokens.length === 0) {
      // Browse / filter-only mode: include all non-hidden docs matching filter
      for (const docId of inv.docIds) {
        if (merch.hiddenSet.has(docId)) continue;
        const doc = rec.documents[docId];
        if (filterAst && !evaluateFilterAst(filterAst, doc)) continue;
        scored.set(docId, {
          docId,
          score: 1.0,
          matchedTerms: new Set(),
          exactMatches: 0,
          typoCount: 0,
          fieldHits: {},
          boosts: []
        });
      }
    } else {
      const expandedEntries = Array.from(expandedMap.entries());
      const lastOrigToken = qTokens[qTokens.length - 1];

      for (const [qTerm, expMeta] of expandedEntries) {
        const isLast = expMeta.source === 'original' && qTerm === lastOrigToken;
        const candidates = inv.resolveCandidateTerms(qTerm, isLast);

        for (const [indexedTerm, candMeta] of candidates.entries()) {
          const termPostings = inv.postings.get(indexedTerm);
          if (!termPostings) continue;
          const df = termPostings.size;
          const idf = Math.log(1 + (N - df + 0.5) / (df + 0.5));

          for (const [docId, docFields] of termPostings.entries()) {
            if (merch.hiddenSet.has(docId)) continue;
            const doc = rec.documents[docId];
            if (filterAst && !evaluateFilterAst(filterAst, doc)) continue;

            // Compute BM25F pseudo term frequency across weighted fields
            let weightedTf = 0;
            const fieldLens = inv.docFieldLengths.get(docId);
            const hitFields = [];

            for (const [field, tf] of docFields.entries()) {
              if (candMeta.matchType === 'typo' && disableTypoFields.has(field)) continue;
              const wf = fieldWeightMap.get(field) || 1.0;
              const dl = fieldLens?.get(field) || 1;
              const avgdl = inv.fieldAvgLen.get(field) || 1;
              const normTf = tf / ((1 - b) + b * (dl / avgdl));
              weightedTf += wf * normTf;
              hitFields.push(field);
            }
            if (weightedTf <= 0) continue;

            const bm25f = idf * ((weightedTf * (k1 + 1)) / (weightedTf + k1));
            const termScore = bm25f * expMeta.weight * candMeta.weight;

            let entry = scored.get(docId);
            if (!entry) {
              entry = {
                docId,
                score: 0,
                matchedTerms: new Set(),
                exactMatches: 0,
                typoCount: 0,
                fieldHits: {},
                boosts: []
              };
              scored.set(docId, entry);
            }
            entry.score += termScore;
            entry.matchedTerms.add(indexedTerm);
            matchedTermsGlobal.add(indexedTerm);
            if (candMeta.matchType === 'exact') entry.exactMatches += 1;
            if (candMeta.matchType === 'typo') entry.typoCount += candMeta.editDistance;
            for (const hf of hitFields) {
              entry.fieldHits[hf] = (entry.fieldHits[hf] || 0) + 1;
            }
          }
        }
      }

      // Bonus for matching multiple distinct original query tokens (coordination / phrase proximity)
      for (const entry of scored.values()) {
        const doc = rec.documents[entry.docId];
        if (qTokens.length > 1) {
          const titleNorm = normalizeText(doc.title || doc.name || '');
          if (titleNorm.includes(qTokens.join(' '))) {
            entry.score *= 1.35; // Exact phrase boost in title
          }
          const coverage = Math.min(1, entry.matchedTerms.size / qTokens.length);
          entry.score *= 0.7 + 0.5 * coverage;
        }
      }
    }

    // 5. Apply Merchandising Boost Filters & Inject Pinned Documents (respecting security filter!)
    for (const entry of scored.values()) {
      const doc = rec.documents[entry.docId];
      const { multiplier, matchedBoosts } = computeBoostMultiplier(doc, merch.boostFilters);
      if (multiplier !== 1.0) {
        entry.score *= multiplier;
        entry.boosts = matchedBoosts;
      }
    }

    // Ensure pinned docs that satisfy the security/caller filter are included even if score was 0
    for (const [pinId] of merch.pinnedMap.entries()) {
      if (merch.hiddenSet.has(pinId)) continue;
      const doc = rec.documents[pinId];
      if (!doc) continue;
      if (filterAst && !evaluateFilterAst(filterAst, doc)) continue;
      if (!scored.has(pinId)) {
        scored.set(pinId, {
          docId: pinId,
          score: 0.01,
          matchedTerms: new Set(),
          exactMatches: 0,
          typoCount: 0,
          fieldHits: {},
          boosts: [],
          pinnedOnly: true
        });
      }
    }

    // 6. Compute Dynamic Facets & Numeric Stats across ALL matching results
    const requestedFacets = Array.isArray(params.facets) ? params.facets : [];
    const facetFields = requestedFacets.includes('*')
      ? (rec.settings.filterableAttributes || [])
      : requestedFacets;
    const facets = {};
    const facetsStats = {};

    if (facetFields.length > 0) {
      const blocked = new Set(rec.settings.unretrievableAttributes || []);
      for (const field of facetFields) {
        if (blocked.has(field)) continue;
        const counts = {};
        let min = Infinity;
        let max = -Infinity;
        let sum = 0;
        let numCount = 0;

        for (const entry of scored.values()) {
          const doc = rec.documents[entry.docId];
          const val = getFieldValue(doc, field);
          if (val == null) continue;
          const values = Array.isArray(val) ? val : [val];
          for (const v of values) {
            if (typeof v === 'number' && Number.isFinite(v)) {
              if (v < min) min = v;
              if (v > max) max = v;
              sum += v;
              numCount++;
            }
            const key = String(v);
            counts[key] = (counts[key] || 0) + 1;
          }
        }
        facets[field] = counts;
        if (numCount > 0) {
          facetsStats[field] = {
            min,
            max,
            avg: Math.round((sum / numCount) * 100) / 100,
            sum: Math.round(sum * 100) / 100
          };
        }
      }
    }

    // 7. Sort Results (explicit sort > BM25F score + rankingRules tie-breakers)
    const sortSpec = Array.isArray(params.sort)
      ? params.sort
      : (typeof params.sort === 'string' && params.sort ? [params.sort] : []);
    if (sortSpec.length > 0 && Array.isArray(rec.settings.sortableAttributes)) {
      const allowedSort = new Set(rec.settings.sortableAttributes);
      for (const s of sortSpec) {
        const [f] = String(s).split(':');
        if (!allowedSort.has(f)) {
          const err = new Error(`Attribute '${f}' is not configured in sortableAttributes`);
          err.statusCode = 400;
          throw err;
        }
      }
    }

    const rankingList = Array.from(scored.values());
    const compareBySpec = (aDoc, bDoc, specStr) => {
      const [field, dirRaw] = String(specStr).split(':');
      const dir = dirRaw === 'asc' ? 1 : -1;
      const va = getFieldValue(aDoc, field);
      const vb = getFieldValue(bDoc, field);
      if (va == null && vb == null) return 0;
      if (va == null) return 1;
      if (vb == null) return -1;
      if (typeof va === 'number' && typeof vb === 'number') return (va - vb) * dir;
      if (typeof va === 'boolean' && typeof vb === 'boolean') return (Number(va) - Number(vb)) * dir;
      return String(va).localeCompare(String(vb)) * dir;
    };

    rankingList.sort((a, b) => {
      const docA = rec.documents[a.docId];
      const docB = rec.documents[b.docId];
      for (const s of sortSpec) {
        const c = compareBySpec(docA, docB, s);
        if (c !== 0) return c;
      }
      // Primary relevance score
      if (Math.abs(b.score - a.score) > 1e-6) return b.score - a.score;
      // Tie-break by custom rankingRules (e.g. popularity:desc)
      for (const rr of (rec.settings.rankingRules || [])) {
        const c = compareBySpec(docA, docB, rr);
        if (c !== 0) return c;
      }
      return a.docId.localeCompare(b.docId);
    });

    // 8. Apply Merchandising Pinned Positions cleanly
    let finalOrder = rankingList;
    if (merch.pinnedMap.size > 0) {
      const pinnedEntries = [];
      const nonPinned = [];
      for (const entry of rankingList) {
        if (merch.pinnedMap.has(entry.docId)) {
          entry.pinned = true;
          entry.pinnedPosition = merch.pinnedMap.get(entry.docId);
          pinnedEntries.push(entry);
        } else {
          nonPinned.push(entry);
        }
      }
      pinnedEntries.sort((a, b) => a.pinnedPosition - b.pinnedPosition);
      finalOrder = [...nonPinned];
      for (const pe of pinnedEntries) {
        const pos = Math.min(pe.pinnedPosition, finalOrder.length);
        finalOrder.splice(pos, 0, pe);
      }
    }

    // 9. Paginate, Project (Zero-Leakage) & Highlight
    const totalHits = finalOrder.length;
    const totalPages = Math.max(1, Math.ceil(totalHits / hitsPerPage));
    const start = page * hitsPerPage;
    const slice = finalOrder.slice(start, start + hitsPerPage);

    const highlightAttrs = Array.isArray(params.attributesToHighlight)
      ? params.attributesToHighlight
      : searchable.map((s) => s.field);
    const preTag = params.highlightPreTag || '<mark>';
    const postTag = params.highlightPostTag || '</mark>';
    const cropLength = Math.max(40, Math.min(1000, Number(params.cropLength) || 220));
    const blockedAttrs = new Set(rec.settings.unretrievableAttributes || []);

    const hits = slice.map((entry, idx) => {
      const doc = rec.documents[entry.docId];
      const projected = this.projectDocument(rec, doc, params.attributesToRetrieve);

      const _highlightResult = {};
      for (const hf of highlightAttrs) {
        if (blockedAttrs.has(hf)) continue;
        const val = getFieldValue(projected, hf);
        if (typeof val === 'string') {
          _highlightResult[hf] = highlightText(val, entry.matchedTerms, { preTag, postTag, cropLength });
        } else if (Array.isArray(val)) {
          _highlightResult[hf] = val.map((v) =>
            typeof v === 'string' ? highlightText(v, entry.matchedTerms, { preTag, postTag, cropLength }) : v
          );
        }
      }

      const hit = {
        ...projected,
        _score: Math.round(entry.score * 10000) / 10000,
        _position: start + idx,
        _highlightResult
      };

      if (entry.pinned) hit._pinned = true;

      if (explainAllowed) {
        hit._explain = {
          score: hit._score,
          matchedTerms: Array.from(entry.matchedTerms),
          exactMatches: entry.exactMatches,
          typoCount: entry.typoCount,
          fieldHits: entry.fieldHits,
          boosts: entry.boosts,
          pinned: Boolean(entry.pinned)
        };
      }
      return hit;
    });

    const queryId = randomId('qry', 8);
    const processingTimeMs = Math.max(0.01, Math.round((performance.now() - t0) * 100) / 100);

    return {
      queryId,
      index: name,
      query: rawQuery,
      effectiveQuery,
      hits,
      nbHits: totalHits,
      page,
      hitsPerPage,
      nbPages: totalPages,
      processingTimeMs,
      facets,
      facetsStats,
      banners: merch.banners,
      redirect: merch.redirect,
      appliedRules: explainAllowed ? merch.matchedRules : merch.matchedRules.map((r) => r.id)
    };
  }

  /**
   * Instant Typo-Tolerant Prefix Autocomplete & Query Suggestions.
   */
  suggest(name, { q = '', limit = 8, recentPopularQueries = [] } = {}, securityContext = {}) {
    const t0 = performance.now();
    const rec = this.getIndex(name);
    const inv = this.compiled.get(name) || new InvertedIndex(rec);
    const norm = normalizeText(q);
    const maxItems = Math.max(1, Math.min(20, Number(limit) || 8));

    const suggestions = [];
    const seen = new Set();

    // 1. Matching popular historical queries (highest signal)
    if (norm) {
      for (const pq of recentPopularQueries) {
        const pqNorm = normalizeText(pq.query);
        if (!pqNorm || seen.has(pqNorm)) continue;
        if (pqNorm.startsWith(norm) || (norm.length >= 4 && damerauLevenshtein(norm, pqNorm, 1) <= 1)) {
          seen.add(pqNorm);
          suggestions.push({
            text: pq.query,
            type: 'popular_query',
            count: pq.count
          });
          if (suggestions.length >= Math.ceil(maxItems / 2)) break;
        }
      }
    }

    // 2. Document title/name completions via search
    const searchRes = this.search(name, { q, hitsPerPage: maxItems }, securityContext);
    for (const hit of searchRes.hits) {
      const label = hit.title || hit.name || hit.objectID;
      const key = normalizeText(label);
      if (key && !seen.has(key)) {
        seen.add(key);
        suggestions.push({
          text: label,
          type: 'document',
          objectID: hit.objectID,
          category: hit.category || null
        });
      }
      if (suggestions.length >= maxItems) break;
    }

    // 3. Vocabulary prefix completions if still room
    if (norm && suggestions.length < maxItems) {
      const lastWord = norm.split(' ').pop();
      if (lastWord && lastWord.length >= 2) {
        const bucket = inv.prefixBuckets.get(lastWord[0]) || [];
        for (const term of bucket) {
          if (term.startsWith(lastWord) && !seen.has(term)) {
            seen.add(term);
            suggestions.push({ text: term, type: 'term' });
            if (suggestions.length >= maxItems) break;
          }
        }
      }
    }

    return {
      index: name,
      query: q,
      suggestions: suggestions.slice(0, maxItems),
      processingTimeMs: Math.max(0.01, Math.round((performance.now() - t0) * 100) / 100)
    };
  }
}
