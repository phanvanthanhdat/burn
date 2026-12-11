const MACROS = {
  '@yearly': '0 0 1 1 *',
  '@annually': '0 0 1 1 *',
  '@monthly': '0 0 1 * *',
  '@weekly': '0 0 * * 0',
  '@daily': '0 0 * * *',
  '@midnight': '0 0 * * *',
  '@hourly': '0 * * * *',
  '@every_minute': '* * * * *'
};

const MONTH_NAMES = {
  JAN: 1, FEB: 2, MAR: 3, APR: 4, MAY: 5, JUN: 6,
  JUL: 7, AUG: 8, SEP: 9, OCT: 10, NOV: 11, DEC: 12
};

const DOW_NAMES = {
  SUN: 0, MON: 1, TUE: 2, WED: 3, THU: 4, FRI: 5, SAT: 6
};

function normalizeToken(token, nameMap) {
  if (!nameMap) return token;
  let out = token.toUpperCase();
  for (const [name, num] of Object.entries(nameMap)) {
    out = out.replace(new RegExp(`\\b${name}\\b`, 'g'), String(num));
  }
  return out;
}

function parseField(raw, min, max, { nameMap = null, allowSevenAsZero = false, fieldName = 'field' } = {}) {
  const token = normalizeToken(String(raw).trim(), nameMap);
  const isWildcard = token === '*';
  const values = new Set();

  for (const part of token.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) {
      throw cronError(`Empty segment in ${fieldName} field: "${raw}"`);
    }
    const [rangePart, stepPart, ...extra] = trimmed.split('/');
    if (extra.length > 0) {
      throw cronError(`Invalid step syntax in ${fieldName}: "${trimmed}"`);
    }
    let step = 1;
    if (stepPart !== undefined) {
      if (!/^\d+$/.test(stepPart)) {
        throw cronError(`Non-numeric step in ${fieldName}: "${stepPart}"`);
      }
      step = Number.parseInt(stepPart, 10);
      if (step < 1 || step > max - min + 1) {
        throw cronError(`Step out of range in ${fieldName}: ${step}`);
      }
    }

    let start;
    let end;
    if (rangePart === '*') {
      start = min;
      end = max;
    } else if (rangePart.includes('-')) {
      const [sStr, eStr, ...rest] = rangePart.split('-');
      if (rest.length > 0 || !/^\d+$/.test(sStr) || !/^\d+$/.test(eStr)) {
        throw cronError(`Invalid range in ${fieldName}: "${rangePart}"`);
      }
      start = Number.parseInt(sStr, 10);
      end = Number.parseInt(eStr, 10);
      if (allowSevenAsZero && end === 7 && start <= 6) {
        // Handle MON-SUN (1-7) cleanly by adding 0 as well
        for (let v = start; v <= 6; v += step) values.add(v);
        if ((7 - start) % step === 0) values.add(0);
        continue;
      }
      if (start < min || end > max || start > end) {
        throw cronError(`Range bounds out of range in ${fieldName}: ${start}-${end}`);
      }
    } else {
      if (!/^\d+$/.test(rangePart)) {
        throw cronError(`Invalid value in ${fieldName}: "${rangePart}"`);
      }
      let val = Number.parseInt(rangePart, 10);
      if (allowSevenAsZero && val === 7) val = 0;
      if (val < min || val > max) {
        throw cronError(`Value out of range in ${fieldName}: ${val}`);
      }
      start = val;
      end = stepPart !== undefined ? max : val;
    }

    for (let v = start; v <= end; v += step) {
      values.add(allowSevenAsZero && v === 7 ? 0 : v);
    }
  }

  if (values.size === 0) {
    throw cronError(`No valid values resolved for ${fieldName}`);
  }
  return { values, isWildcard };
}

function cronError(message) {
  const err = new Error(message);
  err.statusCode = 400;
  err.code = 'INVALID_CRON_EXPRESSION';
  return err;
}

export function parseCronExpression(expression) {
  if (typeof expression !== 'string' || !expression.trim()) {
    throw cronError('Cron expression is required');
  }
  const normalized = expression.trim();
  const expanded = MACROS[normalized.toLowerCase()] || normalized;
  const parts = expanded.split(/\s+/);
  if (parts.length !== 5) {
    throw cronError(`Expected 5 cron fields (minute hour dom month dow), got ${parts.length}`);
  }

  const minute = parseField(parts[0], 0, 59, { fieldName: 'minute' });
  const hour = parseField(parts[1], 0, 23, { fieldName: 'hour' });
  const dom = parseField(parts[2], 1, 31, { fieldName: 'day-of-month' });
  const month = parseField(parts[3], 1, 12, { nameMap: MONTH_NAMES, fieldName: 'month' });
  const dow = parseField(parts[4], 0, 6, { nameMap: DOW_NAMES, allowSevenAsZero: true, fieldName: 'day-of-week' });

  return {
    expression: normalized,
    expanded,
    minute,
    hour,
    dom,
    month,
    dow
  };
}

export function matchesCron(parsed, date) {
  const min = date.getUTCMinutes();
  const hr = date.getUTCHours();
  const dom = date.getUTCDate();
  const mon = date.getUTCMonth() + 1;
  const dow = date.getUTCDay();

  if (!parsed.minute.values.has(min)) return false;
  if (!parsed.hour.values.has(hr)) return false;
  if (!parsed.month.values.has(mon)) return false;

  const domMatch = parsed.dom.values.has(dom);
  const dowMatch = parsed.dow.values.has(dow);

  // Standard POSIX/Vixie semantics: if both dom and dow are restricted, either match satisfies
  if (!parsed.dom.isWildcard && !parsed.dow.isWildcard) {
    return domMatch || dowMatch;
  }
  return domMatch && dowMatch;
}

export function getNextCronRun(expression, fromDate = new Date()) {
  const parsed = typeof expression === 'string' ? parseCronExpression(expression) : expression;
  const base = fromDate instanceof Date ? fromDate : new Date(fromDate);
  // Start at the next whole minute strictly after base
  const cursor = new Date(Date.UTC(
    base.getUTCFullYear(),
    base.getUTCMonth(),
    base.getUTCDate(),
    base.getUTCHours(),
    base.getUTCMinutes() + 1,
    0,
    0
  ));

  // Scan up to 4 years (covers leap day Feb 29)
  const maxLimit = new Date(cursor.getTime() + 4 * 366 * 24 * 60 * 60 * 1000);
  while (cursor <= maxLimit) {
    const mon = cursor.getUTCMonth() + 1;
    if (!parsed.month.values.has(mon)) {
      cursor.setUTCMonth(cursor.getUTCMonth() + 1, 1);
      cursor.setUTCHours(0, 0, 0, 0);
      continue;
    }

    const dom = cursor.getUTCDate();
    const dow = cursor.getUTCDay();
    const dayMatches = !parsed.dom.isWildcard && !parsed.dow.isWildcard
      ? (parsed.dom.values.has(dom) || parsed.dow.values.has(dow))
      : (parsed.dom.values.has(dom) && parsed.dow.values.has(dow));

    if (!dayMatches) {
      cursor.setUTCDate(cursor.getUTCDate() + 1);
      cursor.setUTCHours(0, 0, 0, 0);
      continue;
    }

    if (!parsed.hour.values.has(cursor.getUTCHours())) {
      cursor.setUTCHours(cursor.getUTCHours() + 1, 0, 0, 0);
      continue;
    }

    if (!parsed.minute.values.has(cursor.getUTCMinutes())) {
      cursor.setUTCMinutes(cursor.getUTCMinutes() + 1, 0, 0);
      continue;
    }

    return new Date(cursor.getTime());
  }

  throw cronError(`No matching run time found within 4 years for expression: ${parsed.expression}`);
}

export function getNextCronRuns(expression, count = 5, fromDate = new Date()) {
  const parsed = parseCronExpression(expression);
  const runs = [];
  let cursor = fromDate instanceof Date ? fromDate : new Date(fromDate);
  const safeCount = Math.min(Math.max(1, Number(count) || 5), 50);
  for (let i = 0; i < safeCount; i += 1) {
    const next = getNextCronRun(parsed, cursor);
    runs.push(next.toISOString());
    cursor = next;
  }
  return runs;
}
