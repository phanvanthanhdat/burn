import { tokenize, foldAccents } from './analyzer.js';
import { generateId } from './security.js';

export const DEFAULT_INDEX_SETTINGS = Object.freeze({
  primaryKey: 'id',
  searchableAttributes: [
    { field: 'title', weight: 4.0 },
    { field: 'name', weight: 4.0 },
    { field: 'sku', weight: 3.5 },
    { field: 'tags', weight: 2.5 },
    { field: 'category', weight: 2.0 },
    { field: 'description', weight: 1.2 },
    { field: 'content', weight: 1.0 }
  ],
  filterableAttributes: ['category', 'brand', 'tenantId', 'inStock', 'price', 'rating', 'section', 'version', 'lang'],
  sortableAttributes: ['price', 'rating', 'popularity', 'updatedAt', 'createdAt'],
  facetAttributes: ['category', 'brand', 'inStock', 'section', 'version', 'lang'],
  customRanking: [{ field: 'popularity', direction: 'desc' }],
  typoTolerance: {
    enabled: true,
    minWordSizeFor1Typo: 4,
    minWordSizeFor2Typos: 8
  },
  bm25: {
    k1: 1.2,
    b: 0.75
  },
  distinctAttribute: null
});

export function normalizeSearchableAttributes(raw) {
  if (!Array.isArray(raw) || raw.length === 0) {
    return DEFAULT_INDEX_SETTINGS.searchableAttributes.map((s) => ({ ...s }));
  }
  return raw.map((entry, idx) => {
    if (typeof entry === 'string') {
      return { field: entry.trim(), weight: Math.max(1.0, 4.0 - idx * 0.5) };
    }
    return {
      field: String(entry.field || '').trim(),
      weight: Math.max(0.1, Number(entry.weight ?? 1.0))
    };
  }).filter((e) => e.field);
}

export function extractFieldText(doc, fieldPath) {
  const parts = String(fieldPath).split('.');
  let cur = doc;
  for (const p of parts) {
    if (cur == null || typeof cur !== 'object') return '';
    cur = cur[p];
  }
  if (cur == null) return '';
  if (Array.isArray(cur)) return cur.map((v) => String(v ?? '')).join(' ');
  if (typeof cur === 'object') return JSON.stringify(cur);
  return String(cur);
}

export function extractFieldValue(doc, fieldPath) {
  const parts = String(fieldPath).split('.');
  let cur = doc;
  for (const p of parts) {
    if (cur == null || typeof cur !== 'object') return undefined;
    cur = cur[p];
  }
  return cur;
}

export function validateIndexName(name) {
  const clean = String(name || '').trim();
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{1,63}$/.test(clean)) {
    throw Object.assign(
      new Error('Index name must be 2–64 chars (alphanumeric, underscore, hyphen)'),
      { statusCode: 400, code: 'INVALID_INDEX_NAME' }
    );
  }
  return clean;
}

/**
 * In-Memory Inverted Index Runtime (Rebuilt cleanly from persistent state on boot).
 * Stores term -> Map(docId -> Map(field -> tf)), doc field lengths, avg field lengths, and vocabulary.
 */
export class InMemoryInvertedIndex {
  constructor(indexRecord) {
    this.indexRecord = indexRecord;
    this.rebuild();
  }

  rebuild() {
    this.postings = new Map(); // term -> Map(docId -> { totalTf, fields: { [field]: tf } })
    this.docFieldLengths = new Map(); // docId -> { [field]: tokenCount }
    this.fieldTotalLength = new Map(); // field -> total token count across all docs
    this.fieldAvgLength = new Map(); // field -> average token count
    this.docCount = 0;
    this.vocabulary = new Set();
    this.prefixBuckets = new Map(); // 2-char prefix -> Set(term)

    const docs = Object.values(this.indexRecord.documents || {});
    for (const doc of docs) {
      this._addDocToPostings(doc);
    }
    this._recomputeAverages();
  }

  _addDocToPostings(doc) {
    const pk = this.indexRecord.settings.primaryKey || 'id';
    const docId = String(doc[pk]);
    const searchable = normalizeSearchableAttributes(this.indexRecord.settings.searchableAttributes);
    const lengths = {};

    for (const { field } of searchable) {
      const text = extractFieldText(doc, field);
      const tokens = tokenize(text, { removeStopwords: false, stem: true, splitCamelCase: true });
      lengths[field] = tokens.length;
      this.fieldTotalLength.set(field, (this.fieldTotalLength.get(field) || 0) + tokens.length);

      const tfMap = new Map();
      for (const tok of tokens) {
        tfMap.set(tok, (tfMap.get(tok) || 0) + 1);
      }

      for (const [term, tf] of tfMap.entries()) {
        let termPostings = this.postings.get(term);
        if (!termPostings) {
          termPostings = new Map();
          this.postings.set(term, termPostings);
          this.vocabulary.add(term);
          const p2 = term.slice(0, 2);
          if (p2) {
            let bucket = this.prefixBuckets.get(p2);
            if (!bucket) {
              bucket = new Set();
              this.prefixBuckets.set(p2, bucket);
            }
            bucket.add(term);
          }
        }
        let docEntry = termPostings.get(docId);
        if (!docEntry) {
          docEntry = { totalTf: 0, fields: {} };
          termPostings.set(docId, docEntry);
        }
        docEntry.totalTf += tf;
        docEntry.fields[field] = tf;
      }
    }

    this.docFieldLengths.set(docId, lengths);
    this.docCount = this.docFieldLengths.size;
  }

  _removeDocFromPostings(docId) {
    const id = String(docId);
    const prevLengths = this.docFieldLengths.get(id);
    if (!prevLengths) return;

    for (const [field, len] of Object.entries(prevLengths)) {
      const nextTotal = Math.max(0, (this.fieldTotalLength.get(field) || 0) - len);
      this.fieldTotalLength.set(field, nextTotal);
    }
    this.docFieldLengths.delete(id);

    for (const [term, termPostings] of this.postings.entries()) {
      if (termPostings.delete(id) && termPostings.size === 0) {
        this.postings.delete(term);
        this.vocabulary.delete(term);
        const p2 = term.slice(0, 2);
        const bucket = this.prefixBuckets.get(p2);
        if (bucket) {
          bucket.delete(term);
          if (bucket.size === 0) this.prefixBuckets.delete(p2);
        }
      }
    }
    this.docCount = this.docFieldLengths.size;
  }

  _recomputeAverages() {
    this.fieldAvgLength.clear();
    const denom = Math.max(1, this.docCount);
    for (const [field, total] of this.fieldTotalLength.entries()) {
      this.fieldAvgLength.set(field, Math.max(1, total / denom));
    }
  }

  upsertDocument(doc) {
    const pk = this.indexRecord.settings.primaryKey || 'id';
    const docId = String(doc[pk]);
    if (this.docFieldLengths.has(docId)) {
      this._removeDocFromPostings(docId);
    }
    this._addDocToPostings(doc);
    this._recomputeAverages();
  }

  deleteDocument(docId) {
    this._removeDocFromPostings(docId);
    this._recomputeAverages();
  }

  getStats() {
    return {
      documentCount: this.docCount,
      uniqueTerms: this.vocabulary.size,
      avgFieldLengths: Object.fromEntries(
        [...this.fieldAvgLength.entries()].map(([k, v]) => [k, Number(v.toFixed(2))])
      )
    };
  }
}

export class IndexRegistry {
  constructor(state) {
    this.state = state;
    this.runtimes = new Map();
    this.rebuildAll();
  }

  rebuildAll() {
    this.runtimes.clear();
    for (const [name, idxRecord] of Object.entries(this.state.indexes || {})) {
      this.runtimes.set(name, new InMemoryInvertedIndex(idxRecord));
    }
  }

  getIndex(name) {
    const idx = this.state.indexes?.[name];
    if (!idx) {
      throw Object.assign(new Error(`Index '${name}' not found`), { statusCode: 404, code: 'INDEX_NOT_FOUND' });
    }
    let runtime = this.runtimes.get(name);
    if (!runtime) {
      runtime = new InMemoryInvertedIndex(idx);
      this.runtimes.set(name, runtime);
    }
    return { record: idx, runtime };
  }

  listIndexes() {
    return Object.values(this.state.indexes || {}).map((idx) => {
      const runtime = this.runtimes.get(idx.name) || new InMemoryInvertedIndex(idx);
      this.runtimes.set(idx.name, runtime);
      return {
        name: idx.name,
        description: idx.description || '',
        createdAt: idx.createdAt,
        updatedAt: idx.updatedAt,
        settings: idx.settings,
        synonymCount: (idx.synonyms || []).length,
        ruleCount: (idx.rules || []).length,
        stats: runtime.getStats()
      };
    });
  }

  createIndex({ name, description = '', settings = {} }) {
    const cleanName = validateIndexName(name);
    if (!this.state.indexes) this.state.indexes = {};
    if (this.state.indexes[cleanName]) {
      throw Object.assign(new Error(`Index '${cleanName}' already exists`), { statusCode: 409, code: 'INDEX_EXISTS' });
    }
    const mergedSettings = {
      ...DEFAULT_INDEX_SETTINGS,
      ...settings,
      searchableAttributes: normalizeSearchableAttributes(settings.searchableAttributes),
      typoTolerance: {
        ...DEFAULT_INDEX_SETTINGS.typoTolerance,
        ...(settings.typoTolerance || {})
      },
      bm25: {
        ...DEFAULT_INDEX_SETTINGS.bm25,
        ...(settings.bm25 || {})
      }
    };
    const now = new Date().toISOString();
    const record = {
      name: cleanName,
      description: String(description || '').slice(0, 300),
      settings: mergedSettings,
      documents: {},
      synonyms: [],
      rules: [],
      createdAt: now,
      updatedAt: now
    };
    this.state.indexes[cleanName] = record;
    const runtime = new InMemoryInvertedIndex(record);
    this.runtimes.set(cleanName, runtime);
    return { record, runtime };
  }

  updateSettings(name, patch = {}) {
    const { record, runtime } = this.getIndex(name);
    const next = { ...record.settings };
    if (patch.primaryKey) next.primaryKey = String(patch.primaryKey);
    if (patch.searchableAttributes) next.searchableAttributes = normalizeSearchableAttributes(patch.searchableAttributes);
    if (Array.isArray(patch.filterableAttributes)) next.filterableAttributes = [...new Set(patch.filterableAttributes.map(String))];
    if (Array.isArray(patch.sortableAttributes)) next.sortableAttributes = [...new Set(patch.sortableAttributes.map(String))];
    if (Array.isArray(patch.facetAttributes)) next.facetAttributes = [...new Set(patch.facetAttributes.map(String))];
    if (Array.isArray(patch.customRanking)) next.customRanking = patch.customRanking;
    if (patch.typoTolerance && typeof patch.typoTolerance === 'object') {
      next.typoTolerance = { ...next.typoTolerance, ...patch.typoTolerance };
    }
    if (patch.bm25 && typeof patch.bm25 === 'object') {
      next.bm25 = {
        k1: Math.max(0.1, Math.min(Number(patch.bm25.k1 ?? next.bm25.k1), 5)),
        b: Math.max(0, Math.min(Number(patch.bm25.b ?? next.bm25.b), 1))
      };
    }
    if (patch.distinctAttribute !== undefined) {
      next.distinctAttribute = patch.distinctAttribute ? String(patch.distinctAttribute) : null;
    }
    record.settings = next;
    record.updatedAt = new Date().toISOString();
    runtime.rebuild();
    return { record, stats: runtime.getStats() };
  }

  deleteIndex(name) {
    this.getIndex(name);
    delete this.state.indexes[name];
    this.runtimes.delete(name);
    return { deleted: name };
  }

  upsertDocuments(name, docsInput) {
    const { record, runtime } = this.getIndex(name);
    const list = Array.isArray(docsInput) ? docsInput : [docsInput];
    if (list.length === 0) {
      throw Object.assign(new Error('At least one document is required'), { statusCode: 400, code: 'EMPTY_BATCH' });
    }
    const pk = record.settings.primaryKey || 'id';
    let inserted = 0;
    let updated = 0;
    const ids = [];

    for (const rawDoc of list) {
      if (!rawDoc || typeof rawDoc !== 'object' || Array.isArray(rawDoc)) {
        throw Object.assign(new Error('Each document must be a JSON object'), { statusCode: 400, code: 'INVALID_DOCUMENT' });
      }
      const doc = { ...rawDoc };
      if (!doc[pk]) {
        doc[pk] = generateId('doc');
      } else {
        doc[pk] = String(doc[pk]);
      }
      const id = doc[pk];
      if (record.documents[id]) updated += 1;
      else inserted += 1;

      record.documents[id] = doc;
      runtime.upsertDocument(doc);
      ids.push(id);
    }

    record.updatedAt = new Date().toISOString();
    return { inserted, updated, totalProcessed: ids.length, ids, stats: runtime.getStats() };
  }

  deleteDocument(name, docId) {
    const { record, runtime } = this.getIndex(name);
    const id = String(docId);
    if (!record.documents[id]) {
      throw Object.assign(new Error(`Document '${id}' not found in index '${name}'`), { statusCode: 404, code: 'DOCUMENT_NOT_FOUND' });
    }
    delete record.documents[id];
    runtime.deleteDocument(id);
    record.updatedAt = new Date().toISOString();
    return { deleted: id, stats: runtime.getStats() };
  }

  clearIndex(name) {
    const { record, runtime } = this.getIndex(name);
    const removed = Object.keys(record.documents).length;
    record.documents = {};
    runtime.rebuild();
    record.updatedAt = new Date().toISOString();
    return { cleared: removed, stats: runtime.getStats() };
  }

  // =========================================================================
  // Synonym Graph Management (Multi-way & One-way)
  // =========================================================================
  upsertSynonym(name, input) {
    const { record } = this.getIndex(name);
    if (!Array.isArray(record.synonyms)) record.synonyms = [];
    const type = input.type === 'one_way' ? 'one_way' : 'synonym';
    const id = input.id ? String(input.id) : generateId('syn');
    let synObj;
    if (type === 'one_way') {
      const inputTerm = foldAccents(input.input || '').trim();
      const targets = (Array.isArray(input.synonyms) ? input.synonyms : []).map((s) => foldAccents(s).trim()).filter(Boolean);
      if (!inputTerm || targets.length === 0) {
        throw Object.assign(new Error('One-way synonym requires input and non-empty synonyms array'), { statusCode: 400, code: 'INVALID_SYNONYM' });
      }
      synObj = { id, type, input: inputTerm, synonyms: [...new Set(targets)], updatedAt: new Date().toISOString() };
    } else {
      const terms = (Array.isArray(input.synonyms) ? input.synonyms : []).map((s) => foldAccents(s).trim()).filter(Boolean);
      const unique = [...new Set(terms)];
      if (unique.length < 2) {
        throw Object.assign(new Error('Multi-way synonym requires at least 2 distinct terms'), { statusCode: 400, code: 'INVALID_SYNONYM' });
      }
      synObj = { id, type, synonyms: unique, updatedAt: new Date().toISOString() };
    }

    const idx = record.synonyms.findIndex((s) => s.id === id);
    if (idx >= 0) record.synonyms[idx] = synObj;
    else record.synonyms.push(synObj);
    record.updatedAt = new Date().toISOString();
    return synObj;
  }

  deleteSynonym(name, synonymId) {
    const { record } = this.getIndex(name);
    const before = (record.synonyms || []).length;
    record.synonyms = (record.synonyms || []).filter((s) => s.id !== synonymId);
    if (record.synonyms.length === before) {
      throw Object.assign(new Error(`Synonym '${synonymId}' not found`), { statusCode: 404, code: 'SYNONYM_NOT_FOUND' });
    }
    record.updatedAt = new Date().toISOString();
    return { deleted: synonymId };
  }
}

/**
 * Expand a query string / term set with configured multi-way & one-way synonyms (cycle-safe, 1-hop).
 */
export function expandSynonyms(queryStr, queryTerms, synonyms = []) {
  const foldedQuery = foldAccents(queryStr).trim();
  const expanded = new Set();
  const matchedSynonyms = [];

  for (const syn of synonyms || []) {
    if (syn.type === 'one_way') {
      const src = foldAccents(syn.input);
      const hit = foldedQuery === src || foldedQuery.includes(src) || queryTerms.some((t) => t.raw === src || t.stemmed === src);
      if (hit) {
        matchedSynonyms.push(syn.id);
        for (const target of syn.synonyms || []) {
          for (const tok of tokenize(target, { stem: true })) {
            expanded.add(tok);
          }
        }
      }
    } else {
      const list = (syn.synonyms || []).map((s) => foldAccents(s));
      const matched = list.some((entry) =>
        foldedQuery === entry ||
        (entry.includes(' ') && foldedQuery.includes(entry)) ||
        queryTerms.some((t) => t.raw === entry || t.stemmed === entry)
      );
      if (matched) {
        matchedSynonyms.push(syn.id);
        for (const entry of list) {
          for (const tok of tokenize(entry, { stem: true })) {
            expanded.add(tok);
          }
        }
      }
    }
  }

  return { expandedTerms: [...expanded], matchedSynonyms };
}
