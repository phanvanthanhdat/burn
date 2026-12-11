function isPlainObject(val) {
  return val !== null && typeof val === 'object' && !Array.isArray(val);
}

function deepEqual(a, b) {
  if (a === b) return true;
  if (a === null || b === null || typeof a !== typeof b) return false;
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (!deepEqual(a[i], b[i])) return false;
    }
    return true;
  }
  if (isPlainObject(a) && isPlainObject(b)) {
    const ka = Object.keys(a);
    const kb = Object.keys(b);
    if (ka.length !== kb.length) return false;
    for (const k of ka) {
      if (!Object.prototype.hasOwnProperty.call(b, k)) return false;
      if (!deepEqual(a[k], b[k])) return false;
    }
    return true;
  }
  return false;
}

export function computeStateDiff(before, after, { maxChanges = 100, maxDepth = 8 } = {}) {
  const changes = [];

  function walk(a, b, prefix, depth) {
    if (changes.length >= maxChanges) return;
    if (deepEqual(a, b)) return;

    if (depth >= maxDepth || !isPlainObject(a) || !isPlainObject(b)) {
      if (a === undefined && b !== undefined) {
        changes.push({ path: prefix || '$', op: 'added', before: null, after: b });
      } else if (a !== undefined && b === undefined) {
        changes.push({ path: prefix || '$', op: 'removed', before: a, after: null });
      } else {
        changes.push({ path: prefix || '$', op: 'changed', before: a ?? null, after: b ?? null });
      }
      return;
    }

    const keys = Array.from(new Set([...Object.keys(a), ...Object.keys(b)])).sort();
    for (const k of keys) {
      if (changes.length >= maxChanges) return;
      const nextPath = prefix ? `${prefix}.${k}` : k;
      const hasA = Object.prototype.hasOwnProperty.call(a, k);
      const hasB = Object.prototype.hasOwnProperty.call(b, k);

      if (!hasA && hasB) {
        changes.push({ path: nextPath, op: 'added', before: null, after: b[k] });
      } else if (hasA && !hasB) {
        changes.push({ path: nextPath, op: 'removed', before: a[k], after: null });
      } else if (!deepEqual(a[k], b[k])) {
        if (isPlainObject(a[k]) && isPlainObject(b[k])) {
          walk(a[k], b[k], nextPath, depth + 1);
        } else {
          changes.push({ path: nextPath, op: 'changed', before: a[k], after: b[k] });
        }
      }
    }
  }

  if (before === undefined && after === undefined) return [];
  if (before === null && after === null) return [];

  walk(before ?? {}, after ?? {}, '', 0);
  return changes;
}
