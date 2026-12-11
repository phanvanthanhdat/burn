import { parseFilterExpression, evaluateFilterAst } from './filter-parser.js';

/**
 * Normalize text for synonym/rule matching: Unicode NFD diacritic folding + lowercase + collapse spaces.
 */
export function normalizeText(str) {
  return String(str || '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/đ/g, 'd')
    .replace(/Đ/g, 'd')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

export function expandQueryWithSynonyms(tokens, synonyms = []) {
  const expanded = new Map(); // term -> { weight, source: 'original'|'synonym' }
  for (const tok of tokens) {
    expanded.set(tok, { weight: 1.0, source: 'original' });
  }
  if (!Array.isArray(synonyms) || synonyms.length === 0 || tokens.length === 0) {
    return expanded;
  }

  const normalizedQuery = tokens.join(' ');
  const tokenSet = new Set(tokens);

  for (const syn of synonyms) {
    if (!syn || syn.enabled === false) continue;
    const type = syn.type === 'oneway' ? 'oneway' : 'twoway';

    if (type === 'twoway') {
      const group = (syn.synonyms || []).map(normalizeText).filter(Boolean);
      const matched = group.some((phrase) => {
        if (phrase.includes(' ')) return normalizedQuery.includes(phrase);
        return tokenSet.has(phrase);
      });
      if (matched) {
        for (const phrase of group) {
          for (const part of phrase.split(' ')) {
            if (part && !expanded.has(part)) {
              expanded.set(part, { weight: 0.72, source: 'synonym' });
            }
          }
        }
      }
    } else {
      const inputNorm = normalizeText(syn.input || '');
      if (!inputNorm) continue;
      const hit = inputNorm.includes(' ')
        ? normalizedQuery.includes(inputNorm)
        : tokenSet.has(inputNorm);
      if (hit) {
        const targets = (syn.synonyms || []).map(normalizeText).filter(Boolean);
        for (const phrase of targets) {
          for (const part of phrase.split(' ')) {
            if (part && !expanded.has(part)) {
              expanded.set(part, { weight: 0.75, source: 'synonym' });
            }
          }
        }
      }
    }
  }

  return expanded;
}

/**
 * Evaluate merchandising query rules for a query + optional context + timestamp.
 */
export function evaluateMerchandisingRules(rules = [], { query = '', context = [], nowMs = Date.now() } = {}) {
  const normQuery = normalizeText(query);
  const queryTokens = normQuery ? normQuery.split(' ') : [];
  const ctxSet = new Set(Array.isArray(context) ? context.map((c) => String(c).toLowerCase()) : []);

  const matchedRules = [];
  const pinnedMap = new Map(); // objectID -> position
  const hiddenSet = new Set();
  const boostFilters = []; // { ast, multiplier, ruleId, name }
  const banners = [];
  let redirect = null;
  let rewrittenQuery = null;

  const sortedRules = [...rules]
    .filter((r) => r && r.enabled !== false)
    .sort((a, b) => (Number(b.priority) || 0) - (Number(a.priority) || 0));

  for (const rule of sortedRules) {
    // Check active campaign schedule window
    if (rule.activeFrom) {
      const fromMs = Date.parse(rule.activeFrom);
      if (Number.isFinite(fromMs) && nowMs < fromMs) continue;
    }
    if (rule.activeUntil) {
      const untilMs = Date.parse(rule.activeUntil);
      if (Number.isFinite(untilMs) && nowMs > untilMs) continue;
    }

    // Check context tag condition
    if (rule.condition?.context) {
      const reqCtx = String(rule.condition.context).toLowerCase();
      if (!ctxSet.has(reqCtx)) continue;
    }

    // Check query match condition
    const cond = rule.condition || {};
    const anchoring = cond.anchoring || 'contains';
    const patternNorm = normalizeText(cond.pattern || '');

    let isMatch = false;
    if (anchoring === 'always') {
      isMatch = true;
    } else if (patternNorm === '' && anchoring === 'exact') {
      isMatch = normQuery === '';
    } else if (patternNorm) {
      if (anchoring === 'exact') {
        isMatch = normQuery === patternNorm;
      } else if (anchoring === 'starts_with') {
        isMatch = normQuery === patternNorm || normQuery.startsWith(`${patternNorm} `);
      } else if (anchoring === 'contains') {
        if (patternNorm.includes(' ')) {
          isMatch = normQuery.includes(patternNorm);
        } else {
          isMatch = queryTokens.includes(patternNorm);
        }
      } else if (anchoring === 'ends_with') {
        isMatch = normQuery === patternNorm || normQuery.endsWith(` ${patternNorm}`);
      }
    }

    if (!isMatch) continue;

    matchedRules.push({
      id: rule.id,
      name: rule.name,
      anchoring,
      pattern: cond.pattern || ''
    });

    const cons = rule.consequence || {};

    if (Array.isArray(cons.pin)) {
      for (const item of cons.pin) {
        if (item && item.objectID != null) {
          const id = String(item.objectID);
          if (!pinnedMap.has(id)) {
            pinnedMap.set(id, Math.max(0, Number(item.position) || 0));
          }
        }
      }
    }

    if (Array.isArray(cons.hide)) {
      for (const id of cons.hide) {
        if (id != null) hiddenSet.add(String(id));
      }
    }

    if (Array.isArray(cons.boostFilters)) {
      for (const bf of cons.boostFilters) {
        if (bf && bf.filter) {
          try {
            const ast = parseFilterExpression(bf.filter);
            const mult = Math.max(0.1, Math.min(20, Number(bf.multiplier) || 1.5));
            boostFilters.push({ ast, multiplier: mult, ruleId: rule.id, name: rule.name });
          } catch {
            // ignore invalid filter in rule
          }
        }
      }
    }

    if (cons.banner) {
      banners.push({
        ruleId: rule.id,
        title: cons.banner.title || '',
        body: cons.banner.body || '',
        ctaText: cons.banner.ctaText || '',
        ctaUrl: cons.banner.ctaUrl || ''
      });
    }

    if (cons.redirect && !redirect) {
      redirect = String(cons.redirect);
    }

    if (cons.replaceQuery && !rewrittenQuery) {
      rewrittenQuery = String(cons.replaceQuery);
    }
  }

  return {
    matchedRules,
    pinnedMap,
    hiddenSet,
    boostFilters,
    banners,
    redirect,
    rewrittenQuery
  };
}

export function computeBoostMultiplier(doc, boostFilters = []) {
  let mult = 1.0;
  const matchedBoosts = [];
  for (const bf of boostFilters) {
    if (evaluateFilterAst(bf.ast, doc)) {
      mult *= bf.multiplier;
      matchedBoosts.push({ ruleId: bf.ruleId, name: bf.name, multiplier: bf.multiplier });
    }
  }
  return { multiplier: mult, matchedBoosts };
}
