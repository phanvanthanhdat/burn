// =========================================================================
// SearchForge Text Analyzer: Unicode/Vietnamese Accent Folding, Code-Aware
// Tokenization, Deterministic Stemming, Damerau-Levenshtein & Safe Snippets
// =========================================================================

export const DEFAULT_STOPWORDS = new Set([
  'a', 'an', 'and', 'are', 'as', 'at', 'be', 'by', 'for', 'from',
  'has', 'he', 'in', 'is', 'it', 'its', 'of', 'on', 'or', 'that',
  'the', 'to', 'was', 'were', 'will', 'with'
]);

/**
 * Fold diacritics (including Vietnamese đ/Đ -> d) and lowercase.
 */
export function foldAccents(input) {
  return String(input || '')
    .replace(/đ/g, 'd')
    .replace(/Đ/g, 'D')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase();
}

/**
 * Lightweight, deterministic English suffix stemmer (zero dependencies).
 * Keeps short words intact so product SKUs and acronyms stay sharp.
 */
export function stemToken(token) {
  const w = String(token || '');
  if (w.length <= 3) return w;
  if (w.endsWith('ies') && w.length > 4) return `${w.slice(0, -3)}y`;
  if (w.endsWith('ing') && w.length > 5) {
    let base = w.slice(0, -3);
    if (base.length > 2 && base[base.length - 1] === base[base.length - 2]) {
      base = base.slice(0, -1);
    }
    return base;
  }
  if (w.endsWith('ed') && w.length > 4) {
    let base = w.slice(0, -2);
    if (base.length > 2 && base[base.length - 1] === base[base.length - 2]) {
      base = base.slice(0, -1);
    }
    return base;
  }
  if (w.endsWith('es') && w.length > 4 && /(ch|sh|x|z|s)es$/.test(w)) {
    return w.slice(0, -2);
  }
  if (w.endsWith('s') && !w.endsWith('ss') && !w.endsWith('us') && !w.endsWith('is') && w.length > 3) {
    return w.slice(0, -1);
  }
  return w;
}

/**
 * Code-aware & natural-language tokenizer:
 * Splits camelCase (createPaymentIntent -> create, payment, intent + full form),
 * snake_case, kebab-case, punctuation, and folds Unicode/Vietnamese diacritics.
 */
export function tokenize(text, {
  removeStopwords = false,
  stem = true,
  splitCamelCase = true,
  stopwords = DEFAULT_STOPWORDS
} = {}) {
  const raw = String(text || '');
  if (!raw.trim()) return [];

  // Extract raw alphanumeric/unicode chunks preserving case first for camelCase splitting
  const rawChunks = raw.match(/[\p{L}\p{N}_-]+/gu) || [];
  const tokens = [];

  for (const chunk of rawChunks) {
    const foldedWhole = foldAccents(chunk).replace(/[_-]+/g, '');
    const subParts = [];

    if (splitCamelCase) {
      // Split on _ and -, then on camelCase transitions
      const hyphenParts = chunk.split(/[_-]+/).filter(Boolean);
      for (const hp of hyphenParts) {
        const camelSplit = hp
          .replace(/([\p{Ll}\p{N}])([\p{Lu}])/gu, '$1 $2')
          .replace(/([\p{Lu}]+)([\p{Lu}][\p{Ll}])/gu, '$1 $2')
          .split(' ')
          .filter(Boolean);
        for (const p of camelSplit) {
          subParts.push(foldAccents(p));
        }
      }
    } else {
      const simpleParts = chunk.split(/[_-]+/).filter(Boolean);
      for (const p of simpleParts) {
        subParts.push(foldAccents(p));
      }
    }

    const candidates = new Set();
    for (const part of subParts) {
      if (!part) continue;
      candidates.add(part);
      if (stem) {
        const stemmed = stemToken(part);
        if (stemmed && stemmed !== part) candidates.add(stemmed);
      }
    }
    // Also index compound identifier (e.g. "createpaymentintent" or "sku104") when multi-part
    if (subParts.length > 1 && foldedWhole.length >= 3 && foldedWhole.length <= 48) {
      candidates.add(foldedWhole);
    }

    for (const tok of candidates) {
      if (removeStopwords && stopwords.has(tok)) continue;
      tokens.push(tok);
    }
  }

  return tokens;
}

/**
 * Analyze a query into ordered unique query tokens (preserving raw folded forms + stems).
 */
export function analyzeQueryTerms(query, { removeStopwords = true, stem = true } = {}) {
  const raw = String(query || '').trim();
  if (!raw) return [];
  const rawChunks = raw.match(/[\p{L}\p{N}_-]+/gu) || [];
  const terms = [];
  const seen = new Set();

  for (const chunk of rawChunks) {
    const parts = chunk
      .replace(/([\p{Ll}\p{N}])([\p{Lu}])/gu, '$1 $2')
      .split(/[_-\s]+/)
      .map((p) => foldAccents(p))
      .filter(Boolean);

    for (const part of parts) {
      if (removeStopwords && DEFAULT_STOPWORDS.has(part) && rawChunks.length > 1) continue;
      const stemmed = stem ? stemToken(part) : part;
      if (!seen.has(part)) {
        seen.add(part);
        terms.push({ raw: part, stemmed });
      }
    }
  }
  return terms;
}

/**
 * Optimal String Alignment (Restricted Damerau-Levenshtein) Distance.
 * Supports insertion, deletion, substitution, AND adjacent transposition (cost 1).
 * Fast early bailout when length difference exceeds maxDistance.
 */
export function damerauLevenshtein(a, b, maxDistance = 2) {
  const s1 = String(a || '');
  const s2 = String(b || '');
  const len1 = s1.length;
  const len2 = s2.length;

  if (s1 === s2) return 0;
  if (Math.abs(len1 - len2) > maxDistance) return maxDistance + 1;
  if (len1 === 0) return len2;
  if (len2 === 0) return len1;

  const dp = Array.from({ length: len1 + 1 }, () => new Int16Array(len2 + 1));
  for (let i = 0; i <= len1; i++) dp[i][0] = i;
  for (let j = 0; j <= len2; j++) dp[0][j] = j;

  for (let i = 1; i <= len1; i++) {
    let rowMin = maxDistance + 1;
    for (let j = 1; j <= len2; j++) {
      const cost = s1[i - 1] === s2[j - 1] ? 0 : 1;
      let val = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
      if (i > 1 && j > 1 && s1[i - 1] === s2[j - 2] && s1[i - 2] === s2[j - 1]) {
        val = Math.min(val, dp[i - 2][j - 2] + 1);
      }
      dp[i][j] = val;
      if (val < rowMin) rowMin = val;
    }
    if (rowMin > maxDistance) return maxDistance + 1;
  }
  return dp[len1][len2];
}

export function maxTyposForTerm(term, typoConfig = {}) {
  if (typoConfig === false || typoConfig?.enabled === false) return 0;
  const minOne = Number(typoConfig.minWordSizeFor1Typo ?? 4);
  const minTwo = Number(typoConfig.minWordSizeFor2Typos ?? 8);
  const len = String(term || '').length;
  if (len < minOne) return 0;
  if (len < minTwo) return 1;
  return 2;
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
 * XSS-Safe Highlighting & Context Snippet Generator.
 * Matches terms accent-insensitively on original text and wraps hits in preTag/postTag.
 */
export function buildHighlightedSnippet(text, queryTerms = [], {
  preTag = '<mark>',
  postTag = '</mark>',
  maxLength = 220
} = {}) {
  const raw = String(text ?? '');
  if (!raw) return '';
  const terms = [...new Set(
    (queryTerms || [])
      .map((t) => foldAccents(typeof t === 'string' ? t : t.raw))
      .filter((t) => t.length >= 2)
  )];

  // Build accent-folded parallel index map (character-by-character alignment)
  const foldedChars = [];
  const origIdxMap = [];
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    const folded = foldAccents(ch);
    for (let k = 0; k < folded.length; k++) {
      foldedChars.push(folded[k]);
      origIdxMap.push(i);
    }
  }
  const foldedStr = foldedChars.join('');

  // Collect non-overlapping highlight intervals on original indices
  const intervals = [];
  for (const term of terms) {
    let pos = foldedStr.indexOf(term);
    while (pos !== -1) {
      const startOrig = origIdxMap[pos];
      const endFoldIdx = Math.min(pos + term.length - 1, origIdxMap.length - 1);
      const endOrig = origIdxMap[endFoldIdx] + 1;
      intervals.push([startOrig, endOrig]);
      pos = foldedStr.indexOf(term, pos + term.length);
    }
  }

  intervals.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  const merged = [];
  for (const iv of intervals) {
    if (merged.length === 0 || iv[0] > merged[merged.length - 1][1]) {
      merged.push([...iv]);
    } else if (iv[1] > merged[merged.length - 1][1]) {
      merged[merged.length - 1][1] = iv[1];
    }
  }

  // Choose snippet window around first hit if text exceeds maxLength
  let winStart = 0;
  let winEnd = raw.length;
  if (raw.length > maxLength) {
    const firstHit = merged.length > 0 ? merged[0][0] : 0;
    winStart = Math.max(0, firstHit - Math.floor(maxLength * 0.3));
    if (winStart > 0) {
      const nextSpace = raw.indexOf(' ', winStart);
      if (nextSpace !== -1 && nextSpace < firstHit) winStart = nextSpace + 1;
    }
    winEnd = Math.min(raw.length, winStart + maxLength);
  }

  let out = winStart > 0 ? '…' : '';
  let cursor = winStart;
  for (const [s, e] of merged) {
    if (e <= winStart || s >= winEnd) continue;
    const cs = Math.max(s, winStart);
    const ce = Math.min(e, winEnd);
    if (cs > cursor) out += escapeHtml(raw.slice(cursor, cs));
    out += `${preTag}${escapeHtml(raw.slice(cs, ce))}${postTag}`;
    cursor = ce;
  }
  if (cursor < winEnd) out += escapeHtml(raw.slice(cursor, winEnd));
  if (winEnd < raw.length) out += '…';
  return out;
}
