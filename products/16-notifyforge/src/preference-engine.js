import { createSignedPortalToken, verifySignedPortalToken } from './security.js';

export const SUPPORTED_CHANNELS = Object.freeze(['in_app', 'email', 'slack', 'discord', 'webhook', 'sms']);

function parseHHMM(hhmm) {
  if (typeof hhmm !== 'string') return null;
  const m = /^(\d{1,2}):(\d{2})$/.exec(hhmm.trim());
  if (!m) return null;
  const h = Number(m[1]);
  const min = Number(m[2]);
  if (h < 0 || h > 23 || min < 0 || min > 59) return null;
  return h * 60 + min;
}

export function getLocalClockParts(nowMs, timeZone = 'UTC') {
  let tz = timeZone || 'UTC';
  let formatter;
  try {
    formatter = new Intl.DateTimeFormat('en-US', {
      timeZone: tz,
      weekday: 'short',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false
    });
  } catch {
    tz = 'UTC';
    formatter = new Intl.DateTimeFormat('en-US', {
      timeZone: 'UTC',
      weekday: 'short',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false
    });
  }
  const parts = formatter.formatToParts(new Date(nowMs));
  const map = {};
  for (const p of parts) {
    if (p.type !== 'literal') map[p.type] = p.value;
  }
  let hour = Number(map.hour);
  if (hour === 24) hour = 0;
  const minute = Number(map.minute) || 0;
  const dayMap = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };
  const weekday = dayMap[map.weekday] ?? 0;
  return {
    timeZone: tz,
    hour,
    minute,
    minutesOfDay: hour * 60 + minute,
    weekday
  };
}

export function evaluateQuietHours(quietHours, timeZone = 'UTC', nowMs = Date.now()) {
  if (!quietHours || !quietHours.enabled) {
    return { inQuietHours: false, deferUntilMs: null };
  }
  const startMin = parseHHMM(quietHours.start || '22:00');
  const endMin = parseHHMM(quietHours.end || '07:00');
  if (startMin === null || endMin === null || startMin === endMin) {
    return { inQuietHours: false, deferUntilMs: null };
  }
  const local = getLocalClockParts(nowMs, timeZone);
  const days = Array.isArray(quietHours.days) && quietHours.days.length > 0 ? quietHours.days : [0, 1, 2, 3, 4, 5, 6];

  let active = false;
  let minutesUntilEnd = 0;

  if (startMin < endMin) {
    // Same-day window, e.g. 13:00 - 15:00
    if (days.includes(local.weekday) && local.minutesOfDay >= startMin && local.minutesOfDay < endMin) {
      active = true;
      minutesUntilEnd = endMin - local.minutesOfDay;
    }
  } else {
    // Overnight window, e.g. 22:00 - 07:00
    if (local.minutesOfDay >= startMin && days.includes(local.weekday)) {
      active = true;
      minutesUntilEnd = (1440 - local.minutesOfDay) + endMin;
    } else if (local.minutesOfDay < endMin) {
      const prevDay = (local.weekday + 6) % 7;
      if (days.includes(prevDay)) {
        active = true;
        minutesUntilEnd = endMin - local.minutesOfDay;
      }
    }
  }

  if (!active) {
    return { inQuietHours: false, deferUntilMs: null };
  }
  const deferUntilMs = nowMs + Math.max(1, minutesUntilEnd) * 60 * 1000;
  return {
    inQuietHours: true,
    deferUntilMs,
    localTime: `${String(local.hour).padStart(2, '0')}:${String(local.minute).padStart(2, '0')}`,
    timeZone: local.timeZone
  };
}

export function evaluateSubscriberPreference({ subscriber, topicKey, channel, critical = false, nowMs = Date.now() }) {
  if (!subscriber) {
    return { allowed: false, action: 'suppressed', reason: 'SUBSCRIBER_NOT_FOUND' };
  }

  // Critical/transactional notifications (e.g., 2FA, security alerts, payment failure) bypass opt-out & quiet hours
  if (critical) {
    return { allowed: true, action: 'deliver', reason: 'CRITICAL_OVERRIDE' };
  }

  const prefs = subscriber.preferences || {};
  if (prefs.globalMute === true) {
    return { allowed: false, action: 'suppressed', reason: 'GLOBAL_UNSUBSCRIBED' };
  }

  const globalChannels = prefs.channels || {};
  if (globalChannels[channel] === false) {
    return { allowed: false, action: 'suppressed', reason: `CHANNEL_MUTED:${channel}` };
  }

  const topicPrefs = (prefs.topics && prefs.topics[topicKey]) || {};
  if (topicPrefs.muted === true) {
    return { allowed: false, action: 'suppressed', reason: `TOPIC_MUTED:${topicKey}` };
  }
  if (topicPrefs.channels && topicPrefs.channels[channel] === false) {
    return { allowed: false, action: 'suppressed', reason: `TOPIC_CHANNEL_MUTED:${topicKey}:${channel}` };
  }

  // Quiet hours check (in_app still delivers silently; outbound push/email/slack/discord/sms/webhook defers)
  if (channel !== 'in_app' && prefs.quietHours && prefs.quietHours.enabled) {
    const qh = evaluateQuietHours(prefs.quietHours, subscriber.timezone || 'UTC', nowMs);
    if (qh.inQuietHours) {
      const mode = prefs.quietHours.mode === 'drop' ? 'drop' : 'defer';
      if (mode === 'drop') {
        return { allowed: false, action: 'suppressed', reason: 'QUIET_HOURS_DROP', quietHours: qh };
      }
      return {
        allowed: false,
        action: 'defer',
        reason: 'QUIET_HOURS_DEFERRED',
        deferUntilMs: qh.deferUntilMs,
        quietHours: qh
      };
    }
  }

  return { allowed: true, action: 'deliver', reason: 'ALLOWED' };
}

export function buildRfc8058Headers({ baseUrl, subscriber, topicKey = null, signingSecret }) {
  const token = createSignedPortalToken(
    {
      purpose: 'unsubscribe',
      subscriberId: subscriber.subscriberId,
      tenantId: subscriber.tenantId || 'default',
      topicKey: topicKey || null,
      tokenVersion: subscriber.tokenVersion || 1
    },
    signingSecret,
    86400 * 30
  );
  const cleanBase = String(baseUrl || 'http://localhost:3016').replace(/\/$/, '');
  const unsubUrl = `${cleanBase}/unsubscribe?token=${encodeURIComponent(token)}`;
  return {
    token,
    unsubscribeUrl: unsubUrl,
    headers: {
      'List-Unsubscribe': `<${unsubUrl}>`,
      'List-Unsubscribe-Post': 'List-Unsubscribe=One-Click'
    }
  };
}

export function createPreferencePortalUrl({ baseUrl, subscriber, signingSecret, ttlSec = 86400 * 7 }) {
  const token = createSignedPortalToken(
    {
      purpose: 'portal',
      subscriberId: subscriber.subscriberId,
      tenantId: subscriber.tenantId || 'default',
      tokenVersion: subscriber.tokenVersion || 1
    },
    signingSecret,
    ttlSec
  );
  const cleanBase = String(baseUrl || 'http://localhost:3016').replace(/\/$/, '');
  return {
    token,
    portalUrl: `${cleanBase}/portal?token=${encodeURIComponent(token)}`
  };
}

export function validateSubscriberPortalToken(token, signingSecret, state, expectedPurpose = null) {
  const res = verifySignedPortalToken(token, signingSecret);
  if (!res.valid) return res;
  const { payload } = res;
  if (expectedPurpose && payload.purpose !== expectedPurpose) {
    return { valid: false, reason: 'WRONG_TOKEN_PURPOSE' };
  }
  const subscriber = (state.subscribers || []).find((s) => s.subscriberId === payload.subscriberId);
  if (!subscriber) {
    return { valid: false, reason: 'SUBSCRIBER_NOT_FOUND' };
  }
  const currentVer = subscriber.tokenVersion || 1;
  if (payload.tokenVersion !== currentVer) {
    return { valid: false, reason: 'TOKEN_REVOKED' };
  }
  return { valid: true, payload, subscriber };
}

export function applyOneClickUnsubscribe(subscriber, topicKey = null, channel = 'email') {
  if (!subscriber.preferences) {
    subscriber.preferences = { globalMute: false, channels: {}, topics: {}, quietHours: { enabled: false } };
  }
  if (!subscriber.preferences.topics) subscriber.preferences.topics = {};
  if (!subscriber.preferences.channels) subscriber.preferences.channels = {};

  if (topicKey) {
    if (!subscriber.preferences.topics[topicKey]) {
      subscriber.preferences.topics[topicKey] = { muted: false, channels: {} };
    }
    if (!subscriber.preferences.topics[topicKey].channels) {
      subscriber.preferences.topics[topicKey].channels = {};
    }
    subscriber.preferences.topics[topicKey].channels[channel] = false;
  } else {
    subscriber.preferences.channels[channel] = false;
  }
  subscriber.updatedAt = new Date().toISOString();
  return subscriber.preferences;
}

export function sanitizeSubscriberForPortal(subscriber, topics = []) {
  // Zero-leakage projection: excludes internal webhook secrets, internal notes, other tenants
  return {
    subscriberId: subscriber.subscriberId,
    name: subscriber.name || subscriber.subscriberId,
    email: subscriber.email || '',
    locale: subscriber.locale || 'en',
    timezone: subscriber.timezone || 'UTC',
    preferences: subscriber.preferences || {
      globalMute: false,
      channels: { in_app: true, email: true, slack: true, discord: true, webhook: true, sms: true },
      topics: {},
      quietHours: { enabled: false, start: '22:00', end: '07:00', mode: 'defer', days: [0, 1, 2, 3, 4, 5, 6] }
    },
    availableTopics: topics.map((t) => ({
      key: t.key,
      name: t.name,
      description: t.description || '',
      critical: Boolean(t.critical),
      channels: t.channels || []
    }))
  };
}
