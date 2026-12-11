/**
 * Zero-Eval Safe Filter Expression Parser & Evaluator for SearchForge.
 * Supports:
 *   - Comparison: =, !=, >, >=, <, <=
 *   - Set membership: IN ["a", "b"], NOT IN [...]
 *   - Existence: EXISTS field, IS NULL, IS NOT NULL
 *   - Boolean combinators: AND, OR, NOT, parentheses (...)
 *   - Dotted field paths (e.g. "pricing.usd", "meta.tier") with prototype-pollution blocking
 *   - Array-valued document fields (e.g. tags = "ai" matches tags: ["ai", "search"])
 */

const BLOCKED_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function getFieldValue(doc, path) {
  if (!doc || typeof doc !== 'object' || !path) return undefined;
  const parts = String(path).split('.');
  let cur = doc;
  for (const part of parts) {
    if (BLOCKED_KEYS.has(part)) return undefined;
    if (cur == null || typeof cur !== 'object') return undefined;
    cur = Object.prototype.hasOwnProperty.call(cur, part) ? cur[part] : undefined;
  }
  return cur;
}

function tokenizeFilter(input) {
  const tokens = [];
  let i = 0;
  const len = input.length;

  while (i < len) {
    const ch = input[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === '(' || ch === ')' || ch === '[' || ch === ']' || ch === ',') {
      tokens.push({ type: ch, value: ch });
      i++;
      continue;
    }
    if (ch === '=' || ch === '!' || ch === '>' || ch === '<') {
      const two = input.slice(i, i + 2);
      if (two === '!=' || two === '>=' || two === '<=' || two === '==') {
        tokens.push({ type: 'OP', value: two === '==' ? '=' : two });
        i += 2;
        continue;
      }
      if (ch === '=' || ch === '>' || ch === '<') {
        tokens.push({ type: 'OP', value: ch });
        i++;
        continue;
      }
      throw new Error(`Invalid operator at position ${i}`);
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      let val = '';
      i++;
      let closed = false;
      while (i < len) {
        if (input[i] === '\\' && i + 1 < len) {
          val += input[i + 1];
          i += 2;
          continue;
        }
        if (input[i] === quote) {
          closed = true;
          i++;
          break;
        }
        val += input[i];
        i++;
      }
      if (!closed) throw new Error('Unterminated string literal in filter');
      tokens.push({ type: 'STRING', value: val });
      continue;
    }
    if (/[0-9]/.test(ch) || (ch === '-' && i + 1 < len && /[0-9]/.test(input[i + 1]))) {
      let numStr = ch;
      i++;
      while (i < len && /[0-9.]/.test(input[i])) {
        numStr += input[i];
        i++;
      }
      const num = Number(numStr);
      if (!Number.isFinite(num)) throw new Error(`Invalid number literal: ${numStr}`);
      tokens.push({ type: 'NUMBER', value: num });
      continue;
    }
    if (/[A-Za-z_:@$-]/.test(ch)) {
      let ident = ch;
      i++;
      while (i < len && /[A-Za-z0-9_.:@$-]/.test(input[i])) {
        ident += input[i];
        i++;
      }
      const upper = ident.toUpperCase();
      if (upper === 'AND' || upper === 'OR' || upper === 'NOT' || upper === 'IN' || upper === 'EXISTS' || upper === 'IS' || upper === 'NULL') {
        tokens.push({ type: upper, value: upper });
      } else if (upper === 'TRUE' || upper === 'FALSE') {
        tokens.push({ type: 'BOOLEAN', value: upper === 'TRUE' });
      } else {
        tokens.push({ type: 'IDENT', value: ident });
      }
      continue;
    }
    throw new Error(`Unexpected character '${ch}' at position ${i}`);
  }
  return tokens;
}

export function parseFilterExpression(expression) {
  if (expression == null || String(expression).trim() === '') return null;
  const raw = String(expression).trim();
  if (raw.length > 2000) throw new Error('Filter expression exceeds maximum length of 2000 chars');
  const tokens = tokenizeFilter(raw);
  let pos = 0;

  const peek = () => tokens[pos];
  const consume = (expectedType) => {
    const tok = tokens[pos];
    if (!tok || (expectedType && tok.type !== expectedType)) {
      throw new Error(`Expected ${expectedType || 'token'} but got ${tok ? tok.type : 'EOF'}`);
    }
    pos++;
    return tok;
  };

  function parseOr() {
    let left = parseAnd();
    while (peek() && peek().type === 'OR') {
      consume('OR');
      const right = parseAnd();
      left = { type: 'OR', left, right };
    }
    return left;
  }

  function parseAnd() {
    let left = parseUnary();
    while (peek() && peek().type === 'AND') {
      consume('AND');
      const right = parseUnary();
      left = { type: 'AND', left, right };
    }
    return left;
  }

  function parseUnary() {
    if (peek() && peek().type === 'NOT') {
      consume('NOT');
      return { type: 'NOT', expr: parseUnary() };
    }
    return parsePrimary();
  }

  function parseValue() {
    const tok = peek();
    if (!tok) throw new Error('Expected literal value');
    if (tok.type === 'STRING' || tok.type === 'NUMBER' || tok.type === 'BOOLEAN') {
      pos++;
      return tok.value;
    }
    if (tok.type === 'NULL') {
      pos++;
      return null;
    }
    if (tok.type === 'IDENT') {
      pos++;
      return tok.value;
    }
    throw new Error(`Unexpected value token ${tok.type}`);
  }

  function parseList() {
    consume('[');
    const items = [];
    if (peek() && peek().type !== ']') {
      items.push(parseValue());
      while (peek() && peek().type === ',') {
        consume(',');
        items.push(parseValue());
      }
    }
    consume(']');
    return items;
  }

  function parsePrimary() {
    const tok = peek();
    if (!tok) throw new Error('Unexpected end of filter expression');
    if (tok.type === '(') {
      consume('(');
      const expr = parseOr();
      consume(')');
      return expr;
    }
    if (tok.type === 'EXISTS') {
      consume('EXISTS');
      const fieldTok = consume('IDENT');
      return { type: 'EXISTS', field: fieldTok.value };
    }
    if (tok.type === 'IDENT') {
      const field = consume('IDENT').value;
      const next = peek();
      if (!next) throw new Error(`Incomplete predicate for field '${field}'`);

      if (next.type === 'IS') {
        consume('IS');
        if (peek() && peek().type === 'NOT') {
          consume('NOT');
          consume('NULL');
          return { type: 'IS_NOT_NULL', field };
        }
        consume('NULL');
        return { type: 'IS_NULL', field };
      }

      if (next.type === 'NOT') {
        consume('NOT');
        consume('IN');
        return { type: 'NOT_IN', field, values: parseList() };
      }

      if (next.type === 'IN') {
        consume('IN');
        return { type: 'IN', field, values: parseList() };
      }

      if (next.type === 'OP') {
        const op = consume('OP').value;
        const value = parseValue();
        return { type: 'CMP', field, op, value };
      }

      throw new Error(`Unexpected token '${next.value}' after field '${field}'`);
    }
    throw new Error(`Unexpected token '${tok.value}' in filter`);
  }

  const ast = parseOr();
  if (pos < tokens.length) {
    throw new Error(`Unexpected trailing token '${tokens[pos].value}' in filter`);
  }
  return ast;
}

export function collectFilterFields(ast, out = new Set()) {
  if (!ast) return out;
  if (ast.field) out.add(ast.field);
  if (ast.left) collectFilterFields(ast.left, out);
  if (ast.right) collectFilterFields(ast.right, out);
  if (ast.expr) collectFilterFields(ast.expr, out);
  return out;
}

function normalizeScalar(v) {
  if (typeof v === 'string') return v.toLowerCase();
  return v;
}

function compareScalar(actual, op, expected) {
  if (actual === undefined) return false;
  if (op === '=') {
    if (typeof actual === 'string' && typeof expected === 'string') {
      return actual.toLowerCase() === expected.toLowerCase();
    }
    return actual === expected;
  }
  if (op === '!=') {
    return !compareScalar(actual, '=', expected);
  }
  const numA = typeof actual === 'number' ? actual : Number(actual);
  const numB = typeof expected === 'number' ? expected : Number(expected);
  if (Number.isFinite(numA) && Number.isFinite(numB)) {
    if (op === '>') return numA > numB;
    if (op === '>=') return numA >= numB;
    if (op === '<') return numA < numB;
    if (op === '<=') return numA <= numB;
  }
  const strA = String(actual);
  const strB = String(expected);
  if (op === '>') return strA > strB;
  if (op === '>=') return strA >= strB;
  if (op === '<') return strA < strB;
  if (op === '<=') return strA <= strB;
  return false;
}

export function evaluateFilterAst(ast, doc) {
  if (!ast) return true;
  switch (ast.type) {
    case 'AND':
      return evaluateFilterAst(ast.left, doc) && evaluateFilterAst(ast.right, doc);
    case 'OR':
      return evaluateFilterAst(ast.left, doc) || evaluateFilterAst(ast.right, doc);
    case 'NOT':
      return !evaluateFilterAst(ast.expr, doc);
    case 'EXISTS': {
      const val = getFieldValue(doc, ast.field);
      return val !== undefined && val !== null;
    }
    case 'IS_NULL': {
      const val = getFieldValue(doc, ast.field);
      return val === undefined || val === null;
    }
    case 'IS_NOT_NULL': {
      const val = getFieldValue(doc, ast.field);
      return val !== undefined && val !== null;
    }
    case 'CMP': {
      const val = getFieldValue(doc, ast.field);
      if (Array.isArray(val)) {
        if (ast.op === '!=') {
          return val.every((item) => compareScalar(item, '!=', ast.value));
        }
        return val.some((item) => compareScalar(item, ast.op, ast.value));
      }
      return compareScalar(val, ast.op, ast.value);
    }
    case 'IN': {
      const val = getFieldValue(doc, ast.field);
      const normalizedSet = new Set(ast.values.map(normalizeScalar));
      if (Array.isArray(val)) {
        return val.some((item) => normalizedSet.has(normalizeScalar(item)));
      }
      return normalizedSet.has(normalizeScalar(val));
    }
    case 'NOT_IN': {
      const val = getFieldValue(doc, ast.field);
      const normalizedSet = new Set(ast.values.map(normalizeScalar));
      if (Array.isArray(val)) {
        return val.every((item) => !normalizedSet.has(normalizeScalar(item)));
      }
      return !normalizedSet.has(normalizeScalar(val));
    }
    default:
      return false;
  }
}

export function combineFilters(filterA, filterB) {
  const a = filterA ? String(filterA).trim() : '';
  const b = filterB ? String(filterB).trim() : '';
  if (a && b) return `(${a}) AND (${b})`;
  return a || b || '';
}
