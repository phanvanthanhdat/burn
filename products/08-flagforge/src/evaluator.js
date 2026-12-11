/**
 * FlagForge Deterministic Evaluation Engine (Zero-Dependency, Shared by Server & Local SDK)
 *
 * Implements:
 * - MurmurHash3 (32-bit x86) exact algorithm for uniform, deterministic sticky bucketing [0, 10000)
 * - FNV-1a 32-bit fallback/secondary hash
 * - Typed variations (boolean, string, number, json)
 * - Global & per-flag instant Canary Kill-Switch
 * - Prerequisite flag evaluation with cycle detection
 * - Scheduled activation/deactivation windows & progressive canary ramps
 * - Reusable User Segments (included/excluded keys + compound attribute rules)
 * - Zero-eval Targeting Rules AST (eq, neq, in, not_in, contains, starts_with, ends_with,
 *   gt, gte, lt, lte, semver_*, regex with ReDoS safety guard, exists, not_exists, segment_*)
 * - Weighted multi-variant percentage rollouts with configurable bucketBy attribute
 */

/**
 * Standard MurmurHash3_x86_32 implementation.
 * Matches canonical reference vectors (e.g., "" seed 0 -> 0x00000000, "hello" seed 0 -> 0x248bfa47).
 */
export function murmurHash3_32(input, seed = 0) {
  const bytes = Buffer.from(String(input), 'utf8');
  const len = bytes.length;
  const nblocks = len >>> 2;
  let h1 = seed >>> 0;
  const c1 = 0xcc9e2d51;
  const c2 = 0x1b873593;

  for (let i = 0; i < nblocks; i++) {
    const offset = i * 4;
    let k1 =
      (bytes[offset] & 0xff) |
      ((bytes[offset + 1] & 0xff) << 8) |
      ((bytes[offset + 2] & 0xff) << 16) |
      ((bytes[offset + 3] & 0xff) << 24);

    k1 = Math.imul(k1, c1);
    k1 = (k1 << 15) | (k1 >>> 17);
    k1 = Math.imul(k1, c2);

    h1 ^= k1;
    h1 = (h1 << 13) | (h1 >>> 19);
    h1 = (Math.imul(h1, 5) + 0xe6546b64) >>> 0;
  }

  const tail = nblocks * 4;
  let k1 = 0;
  switch (len & 3) {
    case 3:
      k1 ^= (bytes[tail + 2] & 0xff) << 16;
    // falls through
    case 2:
      k1 ^= (bytes[tail + 1] & 0xff) << 8;
    // falls through
    case 1:
      k1 ^= bytes[tail] & 0xff;
      k1 = Math.imul(k1, c1);
      k1 = (k1 << 15) | (k1 >>> 17);
      k1 = Math.imul(k1, c2);
      h1 ^= k1;
  }

  h1 ^= len;
  h1 ^= h1 >>> 16;
  h1 = Math.imul(h1, 0x85ebca6b);
  h1 ^= h1 >>> 13;
  h1 = Math.imul(h1, 0xc2b2ae35);
  h1 ^= h1 >>> 16;

  return h1 >>> 0;
}

/**
 * FNV-1a 32-bit hash utility.
 */
export function fnv1a32(input) {
  const bytes = Buffer.from(String(input), 'utf8');
  let hash = 0x811c9dc5;
  for (let i = 0; i < bytes.length; i++) {
    hash ^= bytes[i];
    hash = Math.imul(hash, 0x01000193);
  }
  return hash >>> 0;
}

/**
 * Deterministic bucket in [0, 10000) basis points (0.00% .. 99.99%).
 */
export function computeBucket(flagKey, bucketValue, salt = '', algorithm = 'murmur3') {
  const material = `${flagKey}:${salt}:${String(bucketValue)}`;
  const hash = algorithm === 'fnv1a' ? fnv1a32(material) : murmurHash3_32(material, 0);
  return hash % 10000;
}

/**
 * Extracts a nested attribute from evaluation context using dot notation (e.g. "org.plan").
 * Protects against prototype pollution keys.
 */
export function getContextAttribute(context, attrPath) {
  if (!context || typeof context !== 'object' || !attrPath) return undefined;
  const path = String(attrPath);
  if (path === 'key') return context.key;
  if (Object.prototype.hasOwnProperty.call(context, path)) {
    return context[path];
  }
  const attrs = context.attributes && typeof context.attributes === 'object' ? context.attributes : context;
  if (Object.prototype.hasOwnProperty.call(attrs, path)) {
    return attrs[path];
  }
  const parts = path.split('.');
  let cur = attrs;
  for (const part of parts) {
    if (part === '__proto__' || part === 'constructor' || part === 'prototype') return undefined;
    if (cur == null || typeof cur !== 'object') return undefined;
    if (!Object.prototype.hasOwnProperty.call(cur, part)) {
      cur = undefined;
      break;
    }
    cur = cur[part];
  }
  if (cur !== undefined) return cur;
  // Also try walking top-level context if not found inside context.attributes
  if (attrs !== context) {
    let top = context;
    for (const part of parts) {
      if (part === '__proto__' || part === 'constructor' || part === 'prototype') return undefined;
      if (top == null || typeof top !== 'object' || !Object.prototype.hasOwnProperty.call(top, part)) return undefined;
      top = top[part];
    }
    return top;
  }
  return undefined;
}

/**
 * Strict SemVer comparator supporting major.minor.patch[-prerelease].
 */
export function compareSemver(a, b) {
  const parse = (v) => {
    const clean = String(v ?? '').trim().replace(/^v/i, '');
    const [core, pre = ''] = clean.split('-');
    const parts = core.split('.').map((n) => Number.parseInt(n, 10));
    if (parts.length < 1 || parts.some((n) => Number.isNaN(n))) return null;
    return {
      major: parts[0] || 0,
      minor: parts[1] || 0,
      patch: parts[2] || 0,
      pre
    };
  };
  const pa = parse(a);
  const pb = parse(b);
  if (!pa || !pb) return null;
  if (pa.major !== pb.major) return pa.major > pb.major ? 1 : -1;
  if (pa.minor !== pb.minor) return pa.minor > pb.minor ? 1 : -1;
  if (pa.patch !== pb.patch) return pa.patch > pb.patch ? 1 : -1;
  if (pa.pre === pb.pre) return 0;
  if (!pa.pre) return 1;
  if (!pb.pre) return -1;
  return pa.pre > pb.pre ? 1 : -1;
}

/**
 * ReDoS-safe regex evaluation guard: rejects overly long patterns, excessive quantifiers,
 * and nested repetition groups before compilation.
 */
export function isSafeRegexPattern(pattern) {
  const str = String(pattern ?? '');
  if (str.length === 0 || str.length > 200) return false;
  // Reject classic catastrophic backtracking constructs like (a+)+, (a*)*, (a|aa)+
  if (/\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]/.test(str)) return false;
  if (/(\+|\*|\{\d+,\})\s*(\+|\*|\?)/.test(str)) return false;
  return true;
}

/**
 * Evaluates a single targeting clause against a context and segment lookup map.
 */
export function evaluateClause(clause, context, segmentsMap = new Map()) {
  if (!clause || typeof clause !== 'object') return false;
  const op = String(clause.op || 'eq').toLowerCase();
  const negate = Boolean(clause.negate);
  const values = Array.isArray(clause.values) ? clause.values : clause.value !== undefined ? [clause.value] : [];

  let matched = false;

  if (op === 'segment_match' || op === 'segment_not_match') {
    const anySeg = values.some((segKey) => {
      const seg = segmentsMap instanceof Map ? segmentsMap.get(segKey) : segmentsMap[segKey];
      return seg ? evaluateSegment(seg, context, segmentsMap) : false;
    });
    matched = op === 'segment_match' ? anySeg : !anySeg;
    return negate ? !matched : matched;
  }

  const rawAttr = getContextAttribute(context, clause.attribute);

  if (op === 'exists') {
    matched = rawAttr !== undefined && rawAttr !== null && rawAttr !== '';
    return negate ? !matched : matched;
  }
  if (op === 'not_exists') {
    matched = rawAttr === undefined || rawAttr === null || rawAttr === '';
    return negate ? !matched : matched;
  }

  if (rawAttr === undefined || rawAttr === null) {
    matched = op === 'neq' || op === 'not_in' || op === 'not_contains';
    return negate ? !matched : matched;
  }

  const attrList = Array.isArray(rawAttr) ? rawAttr : [rawAttr];

  switch (op) {
    case 'eq':
    case 'in':
      matched = attrList.some((a) => values.some((v) => String(a) === String(v)));
      break;
    case 'neq':
    case 'not_in':
      matched = !attrList.some((a) => values.some((v) => String(a) === String(v)));
      break;
    case 'contains':
      matched = attrList.some((a) => values.some((v) => String(a).toLowerCase().includes(String(v).toLowerCase())));
      break;
    case 'not_contains':
      matched = !attrList.some((a) => values.some((v) => String(a).toLowerCase().includes(String(v).toLowerCase())));
      break;
    case 'starts_with':
      matched = attrList.some((a) => values.some((v) => String(a).startsWith(String(v))));
      break;
    case 'ends_with':
      matched = attrList.some((a) => values.some((v) => String(a).endsWith(String(v))));
      break;
    case 'gt':
    case 'gte':
    case 'lt':
    case 'lte': {
      const numA = Number(rawAttr);
      const numB = Number(values[0]);
      if (!Number.isNaN(numA) && !Number.isNaN(numB)) {
        if (op === 'gt') matched = numA > numB;
        if (op === 'gte') matched = numA >= numB;
        if (op === 'lt') matched = numA < numB;
        if (op === 'lte') matched = numA <= numB;
      }
      break;
    }
    case 'semver_eq':
    case 'semver_gt':
    case 'semver_gte':
    case 'semver_lt':
    case 'semver_lte': {
      const cmp = compareSemver(rawAttr, values[0]);
      if (cmp !== null) {
        if (op === 'semver_eq') matched = cmp === 0;
        if (op === 'semver_gt') matched = cmp > 0;
        if (op === 'semver_gte') matched = cmp >= 0;
        if (op === 'semver_lt') matched = cmp < 0;
        if (op === 'semver_lte') matched = cmp <= 0;
      }
      break;
    }
    case 'regex': {
      const pat = String(values[0] ?? '');
      if (isSafeRegexPattern(pat)) {
        try {
          const rx = new RegExp(pat);
          matched = attrList.some((a) => rx.test(String(a).slice(0, 1024)));
        } catch {
          matched = false;
        }
      }
      break;
    }
    default:
      matched = false;
  }

  return negate ? !matched : matched;
}

/**
 * Evaluates a reusable User Segment against a context.
 * Precedence: excludedKeys -> includedKeys -> rules (OR of rules, AND of clauses).
 */
export function evaluateSegment(segment, context, segmentsMap = new Map(), visitedSegments = new Set()) {
  if (!segment || !context) return false;
  if (visitedSegments.has(segment.key)) return false;
  visitedSegments.add(segment.key);

  const ctxKey = context.key != null ? String(context.key) : '';
  if (Array.isArray(segment.excludedKeys) && ctxKey && segment.excludedKeys.includes(ctxKey)) {
    return false;
  }
  if (Array.isArray(segment.includedKeys) && ctxKey && segment.includedKeys.includes(ctxKey)) {
    return true;
  }
  const rules = Array.isArray(segment.rules) ? segment.rules : [];
  for (const rule of rules) {
    const clauses = Array.isArray(rule.clauses) ? rule.clauses : [];
    if (clauses.length === 0) continue;
    const allMatch = clauses.every((c) => {
      if (c.op === 'segment_match' || c.op === 'segment_not_match') {
        const vals = Array.isArray(c.values) ? c.values : c.value !== undefined ? [c.value] : [];
        const anySeg = vals.some((sk) => {
          const nested = segmentsMap instanceof Map ? segmentsMap.get(sk) : segmentsMap[sk];
          return nested ? evaluateSegment(nested, context, segmentsMap, new Set(visitedSegments)) : false;
        });
        const res = c.op === 'segment_match' ? anySeg : !anySeg;
        return c.negate ? !res : res;
      }
      return evaluateClause(c, context, segmentsMap);
    });
    if (allMatch) {
      if (typeof rule.weight === 'number' && rule.weight < 10000) {
        const bucketAttr = rule.bucketBy || 'key';
        const bucketVal = getContextAttribute(context, bucketAttr) ?? ctxKey;
        const bucket = computeBucket(`seg:${segment.key}`, bucketVal, segment.salt || '');
        if (bucket < rule.weight) return true;
      } else {
        return true;
      }
    }
  }
  return false;
}

/**
 * Resolves a variation object from a flag's variations array.
 */
export function findVariation(flag, variationKey) {
  if (!flag || !Array.isArray(flag.variations)) return null;
  return flag.variations.find((v) => v.key === variationKey) || null;
}

/**
 * Selects a variation from a weighted rollout definition.
 * Rollout items: [{ variationKey, weight }] where weights are in basis points (0..10000) or percentages (sum <= 100 -> auto-scaled x100).
 */
export function selectFromRollout(flag, rollout, context) {
  const items = Array.isArray(rollout?.variations) ? rollout.variations : Array.isArray(rollout) ? rollout : [];
  if (items.length === 0) {
    return { variationKey: flag.offVariation, bucket: null };
  }
  const bucketBy = rollout?.bucketBy || 'key';
  const bucketVal = getContextAttribute(context, bucketBy) ?? context?.key ?? 'anonymous';
  const salt = rollout?.salt ?? flag.salt ?? '';
  const algorithm = rollout?.algorithm || 'murmur3';
  const bucket = computeBucket(flag.key, bucketVal, salt, algorithm);

  const totalWeight = items.reduce((acc, it) => acc + Math.max(0, Number(it.weight) || 0), 0);
  const scale = totalWeight > 0 && totalWeight <= 100 ? 100 : 1;

  let cumulative = 0;
  for (const item of items) {
    const w = Math.max(0, Number(item.weight) || 0) * scale;
    cumulative += w;
    if (bucket < cumulative) {
      return { variationKey: item.variationKey, bucket, bucketBy, bucketVal: String(bucketVal) };
    }
  }
  return {
    variationKey: items[items.length - 1].variationKey,
    bucket,
    bucketBy,
    bucketVal: String(bucketVal)
  };
}

/**
 * Resolves active progressive canary schedule step if configured on an environment flag state.
 */
function resolveScheduledOverride(envConfig, nowMs) {
  const sched = envConfig?.schedule;
  if (!sched || typeof sched !== 'object') return null;

  if (sched.enableAt && nowMs < new Date(sched.enableAt).getTime()) {
    return { forceOff: true, reason: 'SCHEDULE_NOT_STARTED' };
  }
  if (sched.disableAt && nowMs >= new Date(sched.disableAt).getTime()) {
    return { forceOff: true, reason: 'SCHEDULE_EXPIRED' };
  }
  if (Array.isArray(sched.ramps) && sched.ramps.length > 0) {
    const sorted = [...sched.ramps].sort((a, b) => new Date(a.at).getTime() - new Date(b.at).getTime());
    let activeStep = null;
    for (const step of sorted) {
      if (nowMs >= new Date(step.at).getTime()) {
        activeStep = step;
      }
    }
    if (activeStep) {
      return { rolloutOverride: activeStep.rollout, variationKey: activeStep.variationKey, stepAt: activeStep.at };
    }
  }
  return null;
}

/**
 * Evaluates a single flag for a given environment & user/entity context.
 *
 * @param {object} flag - Flag definition with `environments[env]`
 * @param {object} options
 * @param {string} options.environment - Target environment key (e.g. 'production')
 * @param {object} options.context - User/Entity context ({ key, attributes: { ... } })
 * @param {Map|object} [options.flagsMap] - Map of all flags (required for prerequisite evaluation)
 * @param {Map|object} [options.segmentsMap] - Map of all segments
 * @param {boolean} [options.globalKillSwitch] - Emergency global kill switch for this environment
 * @param {number} [options.nowMs] - Timestamp override for deterministic schedule testing
 * @param {Set<string>} [options._visited] - Internal cycle detection tracker
 */
export function evaluateFlag(flag, options = {}) {
  const {
    environment = 'production',
    context = { key: 'anonymous' },
    flagsMap = new Map(),
    segmentsMap = new Map(),
    globalKillSwitch = false,
    nowMs = Date.now(),
    _visited = new Set()
  } = options;

  const evaluatedAt = new Date(nowMs).toISOString();

  if (!flag) {
    return {
      flagKey: null,
      value: null,
      variationKey: null,
      flagVersion: 0,
      reason: { kind: 'ERROR', errorKind: 'FLAG_NOT_FOUND' },
      evaluatedAt
    };
  }

  const getFlag = (k) => (flagsMap instanceof Map ? flagsMap.get(k) : flagsMap[k]);
  const envCfg = flag.environments?.[environment];

  const buildResult = (variationKey, reason) => {
    const variation = findVariation(flag, variationKey) || findVariation(flag, flag.offVariation) || flag.variations?.[0];
    return {
      flagKey: flag.key,
      flagType: flag.type || 'boolean',
      environment,
      value: variation ? variation.value : null,
      variationKey: variation ? variation.key : null,
      variationName: variation ? variation.name : null,
      flagVersion: flag.version || 1,
      reason,
      evaluatedAt
    };
  };

  if (!envCfg) {
    return buildResult(flag.offVariation, { kind: 'ERROR', errorKind: 'ENVIRONMENT_NOT_FOUND' });
  }

  // 1. Global emergency environment kill-switch
  if (globalKillSwitch) {
    return buildResult(envCfg.offVariation || flag.offVariation, {
      kind: 'KILL_SWITCH',
      scope: 'ENVIRONMENT'
    });
  }

  // 2. Per-flag emergency canary kill-switch
  if (envCfg.killSwitchActive) {
    return buildResult(envCfg.offVariation || flag.offVariation, {
      kind: 'KILL_SWITCH',
      scope: 'FLAG',
      killReason: envCfg.killSwitchReason || 'Canary kill-switch engaged'
    });
  }

  // 3. Flag disabled in environment
  if (!envCfg.enabled) {
    return buildResult(envCfg.offVariation || flag.offVariation, { kind: 'OFF' });
  }

  // 4. Schedule window check
  const sched = resolveScheduledOverride(envCfg, nowMs);
  if (sched?.forceOff) {
    return buildResult(envCfg.offVariation || flag.offVariation, { kind: 'OFF', detail: sched.reason });
  }

  // 5. Prerequisite flags with cycle detection
  const prereqs = Array.isArray(envCfg.prerequisites) ? envCfg.prerequisites : [];
  if (prereqs.length > 0) {
    if (_visited.has(flag.key)) {
      return buildResult(envCfg.offVariation || flag.offVariation, {
        kind: 'ERROR',
        errorKind: 'PREREQUISITE_CYCLE_DETECTED',
        prerequisiteKey: flag.key
      });
    }
    const nextVisited = new Set(_visited);
    nextVisited.add(flag.key);

    for (const prereq of prereqs) {
      if (nextVisited.has(prereq.flagKey)) {
        return buildResult(envCfg.offVariation || flag.offVariation, {
          kind: 'ERROR',
          errorKind: 'PREREQUISITE_CYCLE_DETECTED',
          prerequisiteKey: prereq.flagKey
        });
      }
      const parentFlag = getFlag(prereq.flagKey);
      if (!parentFlag) {
        return buildResult(envCfg.offVariation || flag.offVariation, {
          kind: 'PREREQUISITE_FAILED',
          prerequisiteKey: prereq.flagKey
        });
      }
      const parentEval = evaluateFlag(parentFlag, {
        environment,
        context,
        flagsMap,
        segmentsMap,
        globalKillSwitch,
        nowMs,
        _visited: nextVisited
      });
      if (parentEval.reason?.errorKind === 'PREREQUISITE_CYCLE_DETECTED') {
        return buildResult(envCfg.offVariation || flag.offVariation, parentEval.reason);
      }
      if (parentEval.variationKey !== prereq.variationKey) {
        return buildResult(envCfg.offVariation || flag.offVariation, {
          kind: 'PREREQUISITE_FAILED',
          prerequisiteKey: prereq.flagKey,
          expectedVariation: prereq.variationKey,
          actualVariation: parentEval.variationKey
        });
      }
    }
  }

  // 6. Individual target overrides (QA / VIP exact key match)
  const ctxKey = context?.key != null ? String(context.key) : '';
  const targets = Array.isArray(envCfg.targets) ? envCfg.targets : [];
  if (ctxKey) {
    for (const target of targets) {
      if (Array.isArray(target.values) && target.values.includes(ctxKey)) {
        return buildResult(target.variationKey, {
          kind: 'TARGET_MATCH',
          targetKey: ctxKey
        });
      }
    }
  }

  // 7. Ordered Targeting Rules AST
  const rules = Array.isArray(envCfg.rules) ? envCfg.rules : [];
  for (let i = 0; i < rules.length; i++) {
    const rule = rules[i];
    if (rule.disabled) continue;
    const clauses = Array.isArray(rule.clauses) ? rule.clauses : [];
    if (clauses.length === 0) continue;
    const allMatch = clauses.every((clause) => evaluateClause(clause, context, segmentsMap));
    if (allMatch) {
      if (rule.rollout) {
        const picked = selectFromRollout(flag, rule.rollout, context);
        return buildResult(picked.variationKey, {
          kind: 'RULE_MATCH',
          ruleIndex: i,
          ruleId: rule.id || `rule-${i}`,
          ruleName: rule.name || `Rule #${i + 1}`,
          bucket: picked.bucket,
          bucketBy: picked.bucketBy,
          inExperiment: Boolean(rule.trackEvents || envCfg.trackEvents)
        });
      }
      return buildResult(rule.variationKey, {
        kind: 'RULE_MATCH',
        ruleIndex: i,
        ruleId: rule.id || `rule-${i}`,
        ruleName: rule.name || `Rule #${i + 1}`,
        inExperiment: Boolean(rule.trackEvents || envCfg.trackEvents)
      });
    }
  }

  // 8. Progressive Canary Ramp Schedule override (if active)
  if (sched?.rolloutOverride) {
    const picked = selectFromRollout(flag, sched.rolloutOverride, context);
    return buildResult(picked.variationKey, {
      kind: 'SCHEDULE_RAMP',
      stepAt: sched.stepAt,
      bucket: picked.bucket,
      bucketBy: picked.bucketBy,
      inExperiment: Boolean(envCfg.trackEvents)
    });
  }
  if (sched?.variationKey) {
    return buildResult(sched.variationKey, {
      kind: 'SCHEDULE_RAMP',
      stepAt: sched.stepAt,
      inExperiment: Boolean(envCfg.trackEvents)
    });
  }

  // 9. Default Fallthrough (fixed variation or weighted rollout / A/B split)
  const fallthrough = envCfg.fallthrough || {};
  if (fallthrough.rollout) {
    const picked = selectFromRollout(flag, fallthrough.rollout, context);
    return buildResult(picked.variationKey, {
      kind: 'FALLTHROUGH',
      bucket: picked.bucket,
      bucketBy: picked.bucketBy,
      inExperiment: Boolean(envCfg.trackEvents || fallthrough.inExperiment)
    });
  }

  return buildResult(fallthrough.variationKey || flag.offVariation, {
    kind: 'FALLTHROUGH',
    inExperiment: Boolean(envCfg.trackEvents || fallthrough.inExperiment)
  });
}

/**
 * Evaluates all flags in a collection for a context.
 */
export function evaluateAllFlags(flagsList, options = {}) {
  const flagsMap = new Map();
  for (const f of flagsList) {
    flagsMap.set(f.key, f);
  }
  const results = {};
  for (const flag of flagsList) {
    if (options.clientSideOnly && !flag.clientSideAvailable) continue;
    results[flag.key] = evaluateFlag(flag, { ...options, flagsMap });
  }
  return results;
}
