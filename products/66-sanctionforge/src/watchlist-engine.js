'use strict';

const { randomId, sha256Hex, stableStringify, actorLabel, appendAudit } = require('./security');

const EMBARGOED_TERRITORIES = {
  CU: { code: 'CU', name: 'Cuba', group: 'E:2', regime: 'OFAC CACR / BIS E:2', comprehensive: true },
  IR: { code: 'IR', name: 'Iran', group: 'E:1/E:2', regime: 'OFAC ITSR / BIS E:1', comprehensive: true },
  KP: { code: 'KP', name: 'North Korea (DPRK)', group: 'E:1/E:2', regime: 'OFAC NKSR / BIS E:1', comprehensive: true },
  SY: { code: 'SY', name: 'Syria', group: 'E:1/E:2', regime: 'OFAC SySR / BIS E:1', comprehensive: true },
  'UA-CRIMEA': { code: 'UA-CRIMEA', name: 'Crimea Region', group: 'E:1', regime: 'OFAC EO 13685', comprehensive: true },
  'UA-DNR': { code: 'UA-DNR', name: 'Donetsk (DNR)', group: 'E:1', regime: 'OFAC EO 14065', comprehensive: true },
  'UA-LNR': { code: 'UA-LNR', name: 'Luhansk (LNR)', group: 'E:1', regime: 'OFAC EO 14065', comprehensive: true },
};

const HIGH_RISK_D5_COUNTRIES = new Set(['RU', 'BY', 'CN', 'VE', 'MM', 'ZW', 'SD', 'SS', 'AF', 'IQ', 'LY', 'SO', 'YE']);

const CORP_SUFFIX_RE = /\b(?:llc|l\.l\.c|ltd|limited|inc|incorporated|corp|corporation|gmbh|ag|sa|s\.a|sarl|bv|b\.v|nv|n\.v|pte|pty|jsc|ojsc|pjsc|ooo|ao|co|company|holdings|group|international|intl)\b/g;

function normalizeName(input) {
  if (!input) return '';
  return String(input)
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9\s]/g, ' ')
    .replace(CORP_SUFFIX_RE, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function tokenize(normStr) {
  if (!normStr) return [];
  return normStr.split(' ').filter((t) => t.length >= 2);
}

function jaroWinkler(s1, s2) {
  if (!s1 || !s2) return 0;
  if (s1 === s2) return 1;
  const len1 = s1.length;
  const len2 = s2.length;
  const matchDist = Math.max(0, Math.floor(Math.max(len1, len2) / 2) - 1);
  const s1Matches = new Array(len1).fill(false);
  const s2Matches = new Array(len2).fill(false);

  let matches = 0;
  for (let i = 0; i < len1; i += 1) {
    const start = Math.max(0, i - matchDist);
    const end = Math.min(i + matchDist + 1, len2);
    for (let j = start; j < end; j += 1) {
      if (s2Matches[j]) continue;
      if (s1[i] !== s2[j]) continue;
      s1Matches[i] = true;
      s2Matches[j] = true;
      matches += 1;
      break;
    }
  }
  if (matches === 0) return 0;

  let k = 0;
  let transpositions = 0;
  for (let i = 0; i < len1; i += 1) {
    if (!s1Matches[i]) continue;
    while (!s2Matches[k]) k += 1;
    if (s1[i] !== s2[k]) transpositions += 1;
    k += 1;
  }

  const m = matches;
  const jaro = (m / len1 + m / len2 + (m - transpositions / 2) / m) / 3;
  let prefix = 0;
  const maxPrefix = Math.min(4, len1, len2);
  for (let i = 0; i < maxPrefix; i += 1) {
    if (s1[i] === s2[i]) prefix += 1;
    else break;
  }
  return jaro + prefix * 0.1 * (1 - jaro);
}

function damerauLevenshteinDistance(a, b) {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i += 1) dp[i][0] = i;
  for (let j = 0; j <= n; j += 1) dp[0][j] = j;

  for (let i = 1; i <= m; i += 1) {
    for (let j = 1; j <= n; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + 1);
      }
    }
  }
  return dp[m][n];
}

function damerauSimilarity(a, b) {
  if (!a || !b) return 0;
  if (a === b) return 1;
  const maxLen = Math.max(a.length, b.length);
  const dist = damerauLevenshteinDistance(a, b);
  return Math.max(0, 1 - dist / maxLen);
}

function soundex(word) {
  if (!word) return '';
  const clean = word.toUpperCase().replace(/[^A-Z]/g, '');
  if (!clean) return '';
  const first = clean[0];
  const map = {
    B: '1', F: '1', P: '1', V: '1',
    C: '2', G: '2', J: '2', K: '2', Q: '2', S: '2', X: '2', Z: '2',
    D: '3', T: '3',
    L: '4',
    M: '5', N: '5',
    R: '6',
  };
  let code = first;
  let prev = map[first] || '';
  for (let i = 1; i < clean.length && code.length < 4; i += 1) {
    const digit = map[clean[i]] || '';
    if (digit && digit !== prev) {
      code += digit;
    }
    prev = digit;
  }
  return code.padEnd(4, '0');
}

function tokenJaccardAndPhonetic(tokensA, tokensB) {
  if (tokensA.length === 0 || tokensB.length === 0) return { jaccard: 0, phonetic: 0 };
  const setA = new Set(tokensA);
  const setB = new Set(tokensB);
  let inter = 0;
  for (const t of setA) {
    if (setB.has(t)) inter += 1;
  }
  const union = new Set([...setA, ...setB]).size;
  const jaccard = union > 0 ? inter / union : 0;

  const sdxA = new Set(tokensA.map(soundex).filter(Boolean));
  const sdxB = new Set(tokensB.map(soundex).filter(Boolean));
  let sdxInter = 0;
  for (const c of sdxA) {
    if (sdxB.has(c)) sdxInter += 1;
  }
  const sdxUnion = new Set([...sdxA, ...sdxB]).size;
  const phonetic = sdxUnion > 0 ? sdxInter / sdxUnion : 0;

  return { jaccard, phonetic };
}

function computeNameSimilarity(queryName, candidateName) {
  const normQ = normalizeName(queryName);
  const normC = normalizeName(candidateName);
  if (!normQ || !normC) return { score: 0, signals: [] };

  if (normQ === normC) {
    return {
      score: 100,
      signals: ['EXACT_NORMALIZED_NAME'],
      details: { jaroWinkler: 1, damerau: 1, jaccard: 1, phonetic: 1 },
    };
  }

  const jw = jaroWinkler(normQ, normC);
  const dl = damerauSimilarity(normQ, normC);
  const tokensQ = tokenize(normQ);
  const tokensC = tokenize(normC);
  const { jaccard, phonetic } = tokenJaccardAndPhonetic(tokensQ, tokensC);

  // Order-insensitive sorted token comparison catches swapped first/last names
  const sortedQ = [...tokensQ].sort().join(' ');
  const sortedC = [...tokensC].sort().join(' ');
  const sortedJw = sortedQ && sortedC ? jaroWinkler(sortedQ, sortedC) : 0;
  const sortedDl = sortedQ && sortedC ? damerauSimilarity(sortedQ, sortedC) : 0;

  const bestJw = Math.max(jw, sortedJw);
  const bestDl = Math.max(dl, sortedDl);

  // Composite deterministic weighting (integer 0..100)
  const raw = bestJw * 0.42 + bestDl * 0.28 + jaccard * 0.15 + phonetic * 0.15;
  let score = Math.round(raw * 100);
  const signals = [];
  if (bestJw >= 0.88) signals.push('JARO_WINKLER_HIGH');
  if (bestDl >= 0.80) signals.push('DAMERAU_TYPO_MATCH');
  if (jaccard >= 0.50) signals.push('TOKEN_OVERLAP');
  if (phonetic >= 0.65) signals.push('PHONETIC_SOUNDEX_MATCH');
  if (sortedQ === sortedC && tokensQ.length >= 2) {
    score = Math.max(score, 96);
    signals.push('TOKEN_REORDER_EXACT');
  }

  // Multi-token subset alignment: catches evasion where a sanctioned person/entity
  // embeds their full 2+ token name inside a shell name (e.g. "Victor Korsakoff Advisory").
  if (tokensC.length >= 2 && tokensQ.length > tokensC.length && tokensQ.length <= tokensC.length + 3) {
    const used = new Set();
    let totalTokSim = 0;
    let allMatched = true;
    for (const tc of tokensC) {
      let bestIdx = -1;
      let bestSim = 0;
      const sdxC = soundex(tc);
      for (let i = 0; i < tokensQ.length; i += 1) {
        if (used.has(i)) continue;
        const tq = tokensQ[i];
        let sim = Math.max(jaroWinkler(tc, tq), damerauSimilarity(tc, tq));
        if (sdxC && sdxC === soundex(tq) && sim >= 0.75) {
          sim = Math.min(1, sim + 0.05);
        }
        if (sim > bestSim) {
          bestSim = sim;
          bestIdx = i;
        }
      }
      if (bestIdx >= 0 && bestSim >= 0.80) {
        used.add(bestIdx);
        totalTokSim += bestSim;
      } else {
        allMatched = false;
        break;
      }
    }
    if (allMatched) {
      const avgSim = totalTokSim / tokensC.length;
      const extraTokens = tokensQ.length - tokensC.length;
      const subsetScore = Math.max(0, Math.round(avgSim * 96) - extraTokens * 2);
      if (subsetScore > score) {
        score = subsetScore;
        signals.push('SUBSET_ENTITY_NAME_MATCH');
      }
    }
  }

  return {
    score: Math.min(100, Math.max(0, score)),
    signals,
    details: {
      jaroWinkler: Number(bestJw.toFixed(4)),
      damerau: Number(bestDl.toFixed(4)),
      jaccard: Number(jaccard.toFixed(4)),
      phonetic: Number(phonetic.toFixed(4)),
    },
  };
}

function computeListVersionSha256(entries) {
  const canonical = entries
    .map((e) => ({
      id: e.id,
      listSource: e.listSource,
      program: e.program,
      entityType: e.entityType,
      primaryName: e.primaryName,
      aliases: [...(e.aliases || [])].sort(),
      countries: [...(e.countries || [])].sort(),
      identifiers: [...(e.identifiers || [])].sort(),
      domains: [...(e.domains || [])].sort(),
      wallets: [...(e.wallets || [])].sort(),
      active: e.active !== false,
    }))
    .sort((a, b) => a.id.localeCompare(b.id));
  return sha256Hex(stableStringify(canonical));
}

function refreshWatchlistMeta(state) {
  const activeEntries = state.watchlistEntries.filter((e) => e.active !== false);
  state.watchlistMeta = {
    listVersionSha256: computeListVersionSha256(activeEntries),
    totalActiveEntries: activeEntries.length,
    sources: [...new Set(activeEntries.map((e) => e.listSource))].sort(),
    updatedAt: new Date().toISOString(),
  };
  return state.watchlistMeta;
}

function upsertWatchlistEntry(state, input, actor) {
  const primaryName = String(input.primaryName || '').trim();
  const listSource = String(input.listSource || 'OFAC_SDN').trim().toUpperCase();
  if (!primaryName) {
    const err = new Error('Watchlist entry requires primaryName.');
    err.status = 400;
    err.code = 'WATCHLIST_INVALID_INPUT';
    throw err;
  }

  const existing = input.id ? state.watchlistEntries.find((e) => e.id === input.id) : null;
  const entry = {
    id: existing ? existing.id : (input.id || randomId('wle', 5)),
    listSource,
    program: String(input.program || 'SDN').trim(),
    entityType: String(input.entityType || 'organization').trim().toLowerCase(),
    primaryName,
    aliases: Array.isArray(input.aliases) ? input.aliases.map((a) => String(a).trim()).filter(Boolean) : [],
    countries: Array.isArray(input.countries) ? input.countries.map((c) => String(c).trim().toUpperCase()).filter(Boolean) : [],
    identifiers: Array.isArray(input.identifiers) ? input.identifiers.map((x) => String(x).trim().toUpperCase()).filter(Boolean) : [],
    domains: Array.isArray(input.domains) ? input.domains.map((d) => String(d).trim().toLowerCase()).filter(Boolean) : [],
    wallets: Array.isArray(input.wallets) ? input.wallets.map((w) => String(w).trim().toLowerCase()).filter(Boolean) : [],
    active: input.active !== false,
    updatedAt: new Date().toISOString(),
    updatedBy: actorLabel(actor),
  };

  if (existing) {
    Object.assign(existing, entry);
  } else {
    state.watchlistEntries.push(entry);
  }
  const meta = refreshWatchlistMeta(state);
  appendAudit(state, {
    actor,
    action: existing ? 'WATCHLIST_ENTRY_UPDATED' : 'WATCHLIST_ENTRY_ADDED',
    resourceType: 'watchlist_entry',
    resourceId: entry.id,
    details: { listSource: entry.listSource, primaryName: entry.primaryName, listVersionSha256: meta.listVersionSha256 },
  });
  return { entry, watchlistMeta: meta };
}

function checkEmbargoedCountry(countryCode) {
  if (!countryCode) return null;
  const code = String(countryCode).trim().toUpperCase();
  if (EMBARGOED_TERRITORIES[code]) {
    return EMBARGOED_TERRITORIES[code];
  }
  return null;
}

function matchSubjectAgainstWatchlist(state, subject, threshold = 78) {
  const queryNames = [subject.name, ...(Array.isArray(subject.aliases) ? subject.aliases : [])]
    .map((n) => String(n || '').trim())
    .filter(Boolean);
  const queryIds = new Set(
    (Array.isArray(subject.identifiers) ? subject.identifiers : [])
      .map((x) => String(x).trim().toUpperCase())
      .filter(Boolean)
  );
  const queryDomains = new Set(
    (Array.isArray(subject.domains) ? subject.domains : [])
      .map((d) => String(d).trim().toLowerCase())
      .filter(Boolean)
  );
  const queryWallets = new Set(
    (Array.isArray(subject.wallets) ? subject.wallets : [])
      .map((w) => String(w).trim().toLowerCase())
      .filter(Boolean)
  );

  const matches = [];
  for (const entry of state.watchlistEntries) {
    if (entry.active === false) continue;

    let bestScore = 0;
    let matchedAlias = entry.primaryName;
    let matchedSignals = [];
    let matchDetails = null;

    // 1. Exact Identifier / Wallet / Domain hits -> 100
    for (const id of entry.identifiers || []) {
      if (queryIds.has(id.toUpperCase())) {
        bestScore = 100;
        matchedAlias = `ID:${id}`;
        matchedSignals.push('EXACT_IDENTIFIER_MATCH');
      }
    }
    for (const w of entry.wallets || []) {
      if (queryWallets.has(w.toLowerCase())) {
        bestScore = 100;
        matchedAlias = `WALLET:${w}`;
        matchedSignals.push('EXACT_WALLET_MATCH');
      }
    }
    for (const d of entry.domains || []) {
      if (queryDomains.has(d.toLowerCase())) {
        bestScore = Math.max(bestScore, 98);
        matchedAlias = `DOMAIN:${d}`;
        matchedSignals.push('EXACT_DOMAIN_MATCH');
      }
    }

    // 2. Fuzzy Name & Alias comparison
    const candidateNames = [entry.primaryName, ...(entry.aliases || [])];
    for (const qName of queryNames) {
      for (const cName of candidateNames) {
        const res = computeNameSimilarity(qName, cName);
        if (res.score > bestScore) {
          bestScore = res.score;
          matchedAlias = cName;
          matchedSignals = [...new Set([...matchedSignals, ...res.signals])];
          matchDetails = res.details;
        }
      }
    }

    if (bestScore >= threshold) {
      matches.push({
        watchlistEntryId: entry.id,
        listSource: entry.listSource,
        program: entry.program,
        primaryName: entry.primaryName,
        matchedAlias,
        score: bestScore,
        signals: [...new Set(matchedSignals)],
        details: matchDetails,
        countries: entry.countries || [],
      });
    }
  }

  matches.sort((a, b) => b.score - a.score || a.watchlistEntryId.localeCompare(b.watchlistEntryId));
  return matches;
}

module.exports = {
  EMBARGOED_TERRITORIES,
  HIGH_RISK_D5_COUNTRIES,
  normalizeName,
  jaroWinkler,
  damerauLevenshteinDistance,
  soundex,
  computeNameSimilarity,
  computeListVersionSha256,
  refreshWatchlistMeta,
  upsertWatchlistEntry,
  checkEmbargoedCountry,
  matchSubjectAgainstWatchlist,
};
