/**
 * CronPulse 5-Field POSIX/Vixie Cron Parser & Timezone-Aware Next-Run Predictor.
 * Zero external dependencies. Uses native Intl.DateTimeFormat for IANA timezone support.
 */

const MACROS = {
  '@yearly': '0 0 1 1 *',
  '@annually': '0 0 1 1 *',
  '@monthly': '0 0 1 * *',
  '@weekly': '0 0 * * 0',
  '@daily': '0 0 * * *',
  '@midnight': '0 0 * * *',
  '@hourly': '0 * * * *'
};

const MONTH_NAMES = {
  JAN: 1, FEB: 2, MAR: 3, APR: 4, MAY: 5, JUN: 6,
  JUL: 7, AUG: 8, SEP: 9, OCT: 10, NOV: 11, DEC: 12
};

const DOW_NAMES = {
  SUN: 0, MON: 1, TUE: 2, WED: 3, THU: 4, FRI: 5, SAT: 6
};

const FIELD_SPECS = [
  { name: 'minute', min: 0, max: 59, names: null },
  { name: 'hour', min: 0, max: 23, names: null },
  { name: 'dayOfMonth', min: 1, max: 31, names: null },
  { name: 'month', min: 1, max: 12, names: MONTH_NAMES },
  { name: 'dayOfWeek', min: 0, max: 7, names: DOW_NAMES, wrapSevenToZero: true }
];

const tzFormatterCache = new Map();

export function isValidTimezone(tz) {
  if (!tz || typeof tz !== 'string') return false;
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

function getTzFormatter(tz) {
  let fmt = tzFormatterCache.get(tz);
  if (!fmt) {
    fmt = new Intl.DateTimeFormat('en-US', {
      timeZone: tz,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      weekday: 'short',
      hourCycle: 'h23'
    });
    tzFormatterCache.set(tz, fmt);
  }
  return fmt;
}

const WEEKDAY_SHORT_MAP = {
  Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6
};

/**
 * Extracts calendar fields of a UTC Date in the target IANA timezone.
 */
export function getDatePartsInTz(date, tz = 'UTC') {
  if (tz === 'UTC' || tz === 'Etc/UTC') {
    return {
      year: date.getUTCFullYear(),
      month: date.getUTCMonth() + 1,
      dayOfMonth: date.getUTCDate(),
      hour: date.getUTCHours(),
      minute: date.getUTCMinutes(),
      dayOfWeek: date.getUTCDay()
    };
  }
  const parts = getTzFormatter(tz).formatToParts(date);
  const out = {};
  for (const p of parts) {
    if (p.type === 'year') out.year = Number(p.value);
    else if (p.type === 'month') out.month = Number(p.value);
    else if (p.type === 'day') out.dayOfMonth = Number(p.value);
    else if (p.type === 'hour') out.hour = Number(p.value) % 24;
    else if (p.type === 'minute') out.minute = Number(p.value);
    else if (p.type === 'weekday') out.dayOfWeek = WEEKDAY_SHORT_MAP[p.value];
  }
  return out;
}

function replaceNamedTokens(token, names) {
  if (!names) return token;
  let result = token.toUpperCase();
  for (const [k, v] of Object.entries(names)) {
    result = result.replace(new RegExp(`\\b${k}\\b`, 'g'), String(v));
  }
  return result;
}

function parseField(rawToken, spec) {
  const token = replaceNamedTokens(rawToken.trim(), spec.names);
  if (!token) throw new Error(`Empty ${spec.name} field`);

  const values = new Set();
  const isWildcard = token === '*';
  const segments = token.split(',');

  for (const seg of segments) {
    if (!seg) throw new Error(`Invalid list segment in ${spec.name}: "${rawToken}"`);
    const stepParts = seg.split('/');
    if (stepParts.length > 2) {
      throw new Error(`Invalid step syntax in ${spec.name}: "${seg}"`);
    }

    const base = stepParts[0];
    let step = 1;
    if (stepParts.length === 2) {
      if (!/^\d+$/.test(stepParts[1])) {
        throw new Error(`Invalid step value in ${spec.name}: "${stepParts[1]}"`);
      }
      step = Number(stepParts[1]);
      if (step <= 0) throw new Error(`Step must be > 0 in ${spec.name}`);
    }

    let start;
    let end;
    if (base === '*') {
      start = spec.min;
      end = spec.wrapSevenToZero ? 6 : spec.max;
    } else if (base.includes('-')) {
      const rangeParts = base.split('-');
      if (rangeParts.length !== 2 || !/^\d+$/.test(rangeParts[0]) || !/^\d+$/.test(rangeParts[1])) {
        throw new Error(`Invalid range in ${spec.name}: "${base}"`);
      }
      start = Number(rangeParts[0]);
      end = Number(rangeParts[1]);
      if (start < spec.min || end > spec.max || start > end) {
        throw new Error(`Range out of bounds in ${spec.name}: "${base}" (allowed ${spec.min}-${spec.max})`);
      }
    } else {
      if (!/^\d+$/.test(base)) {
        throw new Error(`Invalid value in ${spec.name}: "${base}"`);
      }
      start = Number(base);
      if (start < spec.min || start > spec.max) {
        throw new Error(`Value out of bounds in ${spec.name}: ${start} (allowed ${spec.min}-${spec.max})`);
      }
      end = stepParts.length === 2 ? (spec.wrapSevenToZero ? 6 : spec.max) : start;
    }

    for (let v = start; v <= end; v += step) {
      values.add(spec.wrapSevenToZero && v === 7 ? 0 : v);
    }
  }

  if (values.size === 0) {
    throw new Error(`No matching values for ${spec.name}: "${rawToken}"`);
  }

  return {
    raw: rawToken,
    isWildcard,
    values
  };
}

/**
 * Parses a 5-field cron expression or @macro.
 */
export function parseCron(expression) {
  if (typeof expression !== 'string' || !expression.trim()) {
    throw new Error('Cron expression must be a non-empty string');
  }
  const trimmed = expression.trim();
  const expanded = MACROS[trimmed.toLowerCase()] || trimmed;
  const fields = expanded.split(/\s+/);
  if (fields.length !== 5) {
    throw new Error(`Cron expression must have exactly 5 fields (got ${fields.length}): "${expression}"`);
  }

  const parsed = {};
  for (let i = 0; i < 5; i++) {
    parsed[FIELD_SPECS[i].name] = parseField(fields[i], FIELD_SPECS[i]);
  }

  return {
    expression: trimmed,
    expanded,
    fields: parsed,
    description: describeCron(trimmed, expanded, parsed)
  };
}

function describeCron(original, expanded, fields) {
  const lower = original.toLowerCase();
  if (lower === '@hourly' || expanded === '0 * * * *') return 'Every hour at minute 0';
  if (lower === '@daily' || lower === '@midnight' || expanded === '0 0 * * *') return 'Daily at 00:00';
  if (lower === '@weekly' || expanded === '0 0 * * 0') return 'Weekly on Sunday at 00:00';
  if (lower === '@monthly' || expanded === '0 0 1 * *') return 'Monthly on day 1 at 00:00';
  if (lower === '@yearly' || lower === '@annually' || expanded === '0 0 1 1 *') return 'Yearly on Jan 1 at 00:00';
  if (expanded === '* * * * *') return 'Every minute';
  const parts = expanded.split(' ');
  if (parts[0].startsWith('*/') && parts[1] === '*' && parts[2] === '*' && parts[3] === '*' && parts[4] === '*') {
    return `Every ${parts[0].slice(2)} minutes`;
  }
  if (/^\d+$/.test(parts[0]) && parts[1].startsWith('*/') && parts[2] === '*' && parts[3] === '*' && parts[4] === '*') {
    return `Every ${parts[1].slice(2)} hours at minute ${parts[0].padStart(2, '0')}`;
  }
  if (/^\d+$/.test(parts[0]) && /^\d+$/.test(parts[1]) && parts[2] === '*' && parts[3] === '*' && parts[4] === '*') {
    return `Daily at ${parts[1].padStart(2, '0')}:${parts[0].padStart(2, '0')}`;
  }
  return `Cron schedule (${expanded})`;
}

/**
 * Checks whether a calendar parts object matches a parsed cron expression.
 * Implements standard Vixie cron semantics: when both dayOfMonth and dayOfWeek
 * are restricted (neither is wildcard '*'), a match occurs if EITHER matches.
 */
export function matchesCronParts(parsed, parts) {
  const { minute, hour, dayOfMonth, month, dayOfWeek } = parsed.fields;
  if (!month.values.has(parts.month)) return false;
  if (!hour.values.has(parts.hour)) return false;
  if (!minute.values.has(parts.minute)) return false;

  const domRestricted = !dayOfMonth.isWildcard;
  const dowRestricted = !dayOfWeek.isWildcard;

  if (domRestricted && dowRestricted) {
    return dayOfMonth.values.has(parts.dayOfMonth) || dayOfWeek.values.has(parts.dayOfWeek);
  }
  if (domRestricted) return dayOfMonth.values.has(parts.dayOfMonth);
  if (dowRestricted) return dayOfWeek.values.has(parts.dayOfWeek);
  return true;
}

/**
 * Computes the next scheduled execution Date strictly after `fromDate`.
 * Uses adaptive skipping (hour/day jumps when safe in UTC, and fast minute-stepping
 * with day/hour probes in non-UTC timezones to remain 100% DST-safe).
 */
export function getNextRun(expressionOrParsed, fromDate = new Date(), tz = 'UTC') {
  const parsed = typeof expressionOrParsed === 'string' ? parseCron(expressionOrParsed) : expressionOrParsed;
  if (!isValidTimezone(tz)) {
    throw new Error(`Invalid IANA timezone: "${tz}"`);
  }

  const startMs = Math.floor(new Date(fromDate).getTime() / 60_000) * 60_000 + 60_000;
  // Search up to 4 years ahead (covers leap day Feb 29 schedules)
  const maxSteps = 4 * 366 * 24 * 60;
  const isUtc = tz === 'UTC' || tz === 'Etc/UTC';

  let cursorMs = startMs;
  let steps = 0;

  while (steps < maxSteps) {
    const d = new Date(cursorMs);
    const parts = getDatePartsInTz(d, tz);

    if (!parsed.fields.month.values.has(parts.month)) {
      // Jump ahead by 1 day (safe across DST boundaries; minute/hour re-aligned once month matches)
      if (isUtc) {
        const nextMonth = new Date(Date.UTC(parts.year, parts.month, 1, 0, 0, 0));
        const jumpMin = Math.max(1, Math.round((nextMonth.getTime() - cursorMs) / 60_000));
        cursorMs = nextMonth.getTime();
        steps += jumpMin;
      } else {
        cursorMs += 24 * 60 * 60_000;
        // Back up to ensure we don't skip early minutes on month boundary
        const check = getDatePartsInTz(new Date(cursorMs), tz);
        if (parsed.fields.month.values.has(check.month) && check.dayOfMonth === 1) {
          cursorMs -= (check.hour * 60 + check.minute) * 60_000;
        }
        steps += 1440;
      }
      continue;
    }

    const domRestricted = !parsed.fields.dayOfMonth.isWildcard;
    const dowRestricted = !parsed.fields.dayOfWeek.isWildcard;
    let dayMatches = true;
    if (domRestricted && dowRestricted) {
      dayMatches = parsed.fields.dayOfMonth.values.has(parts.dayOfMonth) || parsed.fields.dayOfWeek.values.has(parts.dayOfWeek);
    } else if (domRestricted) {
      dayMatches = parsed.fields.dayOfMonth.values.has(parts.dayOfMonth);
    } else if (dowRestricted) {
      dayMatches = parsed.fields.dayOfWeek.values.has(parts.dayOfWeek);
    }

    if (!dayMatches) {
      if (isUtc) {
        const nextDay = new Date(Date.UTC(parts.year, parts.month - 1, parts.dayOfMonth + 1, 0, 0, 0));
        const jumpMin = Math.max(1, Math.round((nextDay.getTime() - cursorMs) / 60_000));
        cursorMs = nextDay.getTime();
        steps += jumpMin;
      } else {
        // Step to approximately 00:00 next day, minus 2 hours safety margin for DST transitions
        const remainHours = Math.max(1, 24 - parts.hour - 2);
        const deltaMin = remainHours > 2 ? remainHours * 60 - parts.minute : 60 - parts.minute;
        cursorMs += Math.max(1, deltaMin) * 60_000;
        steps += Math.max(1, deltaMin);
      }
      continue;
    }

    if (!parsed.fields.hour.values.has(parts.hour)) {
      const jumpMin = Math.max(1, 60 - parts.minute);
      cursorMs += jumpMin * 60_000;
      steps += jumpMin;
      continue;
    }

    if (parsed.fields.minute.values.has(parts.minute)) {
      return d;
    }

    cursorMs += 60_000;
    steps += 1;
  }

  throw new Error(`No matching execution date found within 4 years for "${parsed.expression}"`);
}

export function getNextRuns(expression, count = 5, fromDate = new Date(), tz = 'UTC') {
  const parsed = parseCron(expression);
  const runs = [];
  let cursor = new Date(fromDate);
  const safeCount = Math.min(Math.max(1, Number(count) || 5), 50);
  for (let i = 0; i < safeCount; i++) {
    const next = getNextRun(parsed, cursor, tz);
    runs.push(next.toISOString());
    cursor = next;
  }
  return runs;
}

/**
 * Computes the next expected deadline for either a cron monitor or interval monitor.
 */
export function computeNextExpectedAt(monitor, fromDate = new Date()) {
  const base = new Date(fromDate);
  if (monitor.scheduleType === 'interval') {
    const intervalSec = Math.max(5, Number(monitor.intervalSec) || 300);
    return new Date(base.getTime() + intervalSec * 1000).toISOString();
  }
  const tz = monitor.timezone || 'UTC';
  const next = getNextRun(monitor.cronExpression, base, tz);
  return next.toISOString();
}
