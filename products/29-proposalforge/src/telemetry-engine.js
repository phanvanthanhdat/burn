'use strict';

const { randomId, sha256Hex, sanitizeObject } = require('./security');

const VALID_TELEMETRY_EVENTS = new Set([
  'open',
  'section_dwell',
  'option_switch',
  'addon_toggle',
  'qty_change',
  'download_pdf',
  'comment',
  'accept_attempt'
]);

function recordTelemetryEvent(state, proposal, rawEvent = {}) {
  const input = sanitizeObject(rawEvent);
  const eventType = VALID_TELEMETRY_EVENTS.has(input.eventType) ? input.eventType : 'section_dwell';
  const durationMs = Math.max(0, Math.min(3600000, Math.round(Number(input.durationMs || 0))));
  const viewerSeed = `${input.viewerEmail || ''}|${input.ip || ''}|${input.userAgent || ''}`;
  const viewerHash = sha256Hex(viewerSeed || 'anon').slice(0, 16);

  const event = {
    id: randomId('tel'),
    proposalId: proposal.id,
    eventType,
    sectionId: input.sectionId ? String(input.sectionId).slice(0, 80) : null,
    sectionTitle: input.sectionTitle ? String(input.sectionTitle).slice(0, 120) : null,
    durationMs,
    viewerHash,
    viewerEmail: input.viewerEmail ? String(input.viewerEmail).trim().toLowerCase() : null,
    meta: input.meta && typeof input.meta === 'object' ? sanitizeObject(input.meta) : {},
    ts: input.ts || new Date().toISOString()
  };

  if (!Array.isArray(state.telemetry)) state.telemetry = [];
  state.telemetry.push(event);
  return event;
}

function summarizeProposalTelemetry(state, proposalId) {
  const events = (state.telemetry || []).filter((e) => e.proposalId === proposalId);
  const uniqueViewers = new Set();
  const sectionsMap = new Map();

  let openCount = 0;
  let totalDwellMs = 0;
  let pricingDwellMs = 0;
  let optionSwitchCount = 0;
  let addonToggleCount = 0;
  let qtyChangeCount = 0;
  let downloadCount = 0;
  let commentCount = 0;
  let acceptAttemptCount = 0;
  let firstViewedAt = null;
  let lastViewedAt = null;

  for (const ev of events) {
    if (ev.viewerHash) uniqueViewers.add(ev.viewerHash);
    if (!firstViewedAt || ev.ts < firstViewedAt) firstViewedAt = ev.ts;
    if (!lastViewedAt || ev.ts > lastViewedAt) lastViewedAt = ev.ts;

    if (ev.eventType === 'open') openCount += 1;
    else if (ev.eventType === 'option_switch') optionSwitchCount += 1;
    else if (ev.eventType === 'addon_toggle') addonToggleCount += 1;
    else if (ev.eventType === 'qty_change') qtyChangeCount += 1;
    else if (ev.eventType === 'download_pdf') downloadCount += 1;
    else if (ev.eventType === 'comment') commentCount += 1;
    else if (ev.eventType === 'accept_attempt') acceptAttemptCount += 1;

    if (ev.durationMs > 0) {
      totalDwellMs += ev.durationMs;
      const key = ev.sectionId || 'general';
      const existing = sectionsMap.get(key) || {
        sectionId: key,
        sectionTitle: ev.sectionTitle || key,
        dwellMs: 0,
        views: 0
      };
      existing.dwellMs += ev.durationMs;
      existing.views += 1;
      if (ev.sectionTitle) existing.sectionTitle = ev.sectionTitle;
      sectionsMap.set(key, existing);

      if (key.toLowerCase().includes('pricing') || String(ev.sectionTitle || '').toLowerCase().includes('pricing')) {
        pricingDwellMs += ev.durationMs;
      }
    }
  }

  // Deterministic Buying Intent Score (0-100)
  let intentScore = 0;
  intentScore += Math.min(20, openCount * 7);
  intentScore += Math.min(18, uniqueViewers.size * 9); // multi-stakeholder sharing signal!
  intentScore += Math.min(20, Math.round(totalDwellMs / 12000)); // 4 min dwell => 20 pts
  intentScore += Math.min(18, Math.round(pricingDwellMs / 6000)); // 1.8 min on pricing => 18 pts
  intentScore += Math.min(14, (optionSwitchCount + addonToggleCount + qtyChangeCount) * 5);
  intentScore += Math.min(10, (downloadCount + commentCount + acceptAttemptCount) * 6);
  intentScore = Math.max(0, Math.min(100, intentScore));

  let temperature = 'cold';
  if (intentScore >= 75) temperature = 'closing_now';
  else if (intentScore >= 50) temperature = 'hot';
  else if (intentScore >= 20) temperature = 'warm';

  const sections = Array.from(sectionsMap.values()).sort((a, b) => b.dwellMs - a.dwellMs);
  const signals = [];
  if (uniqueViewers.size >= 2) signals.push(`Shared across ${uniqueViewers.size} stakeholders`);
  if (pricingDwellMs >= 30000) signals.push(`High pricing focus (${Math.round(pricingDwellMs / 1000)}s)`);
  if (optionSwitchCount + addonToggleCount + qtyChangeCount > 0) {
    signals.push(`Interactive CPQ engagement (${optionSwitchCount} tier switches, ${addonToggleCount} add-on toggles)`);
  }
  if (downloadCount > 0) signals.push(`Exported/printed proposal (${downloadCount}x)`);

  return {
    proposalId,
    eventCount: events.length,
    openCount,
    uniqueStakeholders: uniqueViewers.size,
    totalDwellMs,
    pricingDwellMs,
    optionSwitchCount,
    addonToggleCount,
    qtyChangeCount,
    downloadCount,
    commentCount,
    acceptAttemptCount,
    intentScore,
    temperature,
    signals,
    firstViewedAt,
    lastViewedAt,
    sections
  };
}

module.exports = {
  VALID_TELEMETRY_EVENTS,
  recordTelemetryEvent,
  summarizeProposalTelemetry
};
