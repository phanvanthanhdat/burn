import { normalizeText } from './merchandising-engine.js';
import { randomId } from './security.js';

export class AnalyticsEngine {
  constructor(state) {
    this.state = state;
    if (!this.state.analytics) {
      this.state.analytics = {
        queries: [],
        events: []
      };
    }
  }

  recordQuery({ queryId, index, query, nbHits, processingTimeMs, appliedRules = [], userToken = 'anon', source = 'api' }) {
    const entry = {
      queryId: queryId || randomId('qry', 6),
      ts: new Date().toISOString(),
      index,
      query: String(query || '').trim(),
      normalizedQuery: normalizeText(query || ''),
      nbHits: Number(nbHits) || 0,
      processingTimeMs: Number(processingTimeMs) || 0,
      appliedRules: Array.isArray(appliedRules) ? appliedRules : [],
      userToken: String(userToken || 'anon'),
      source
    };
    this.state.analytics.queries.push(entry);
    // Keep ring buffer bounded to 5000 recent queries for low RAM
    if (this.state.analytics.queries.length > 5000) {
      this.state.analytics.queries.splice(0, this.state.analytics.queries.length - 5000);
    }
    return entry;
  }

  recordEvent({ type, index, queryId, objectID, position = null, revenueCents = 0, userToken = 'anon' }) {
    const cleanType = type === 'conversion' ? 'conversion' : 'click';
    if (!objectID) {
      const err = new Error('objectID is required for search analytics events');
      err.statusCode = 400;
      throw err;
    }
    const ev = {
      id: randomId('evt', 6),
      ts: new Date().toISOString(),
      type: cleanType,
      index: index || null,
      queryId: queryId || null,
      objectID: String(objectID),
      position: position != null ? Number(position) : null,
      revenueCents: cleanType === 'conversion' ? Math.max(0, Math.round(Number(revenueCents) || 0)) : 0,
      userToken: String(userToken || 'anon')
    };
    this.state.analytics.events.push(ev);
    if (this.state.analytics.events.length > 5000) {
      this.state.analytics.events.splice(0, this.state.analytics.events.length - 5000);
    }
    return ev;
  }

  getPopularQueries(index = null, limit = 15) {
    const counts = new Map();
    for (const q of this.state.analytics.queries) {
      if (index && q.index !== index) continue;
      if (!q.normalizedQuery || q.nbHits <= 0) continue;
      const prev = counts.get(q.normalizedQuery) || { query: q.query, normalizedQuery: q.normalizedQuery, count: 0, totalHits: 0, totalMs: 0 };
      prev.count += 1;
      prev.totalHits += q.nbHits;
      prev.totalMs += q.processingTimeMs;
      counts.set(q.normalizedQuery, prev);
    }
    return Array.from(counts.values())
      .map((r) => ({
        query: r.query,
        count: r.count,
        avgHits: Math.round((r.totalHits / r.count) * 10) / 10,
        avgLatencyMs: Math.round((r.totalMs / r.count) * 100) / 100
      }))
      .sort((a, b) => b.count - a.count)
      .slice(0, limit);
  }

  getZeroResultQueries(index = null, limit = 20) {
    const counts = new Map();
    for (const q of this.state.analytics.queries) {
      if (index && q.index !== index) continue;
      if (!q.normalizedQuery || q.nbHits > 0) continue;
      const prev = counts.get(q.normalizedQuery) || {
        query: q.query,
        index: q.index,
        count: 0,
        lastSeenAt: q.ts
      };
      prev.count += 1;
      prev.lastSeenAt = q.ts;
      counts.set(q.normalizedQuery, prev);
    }
    return Array.from(counts.values())
      .sort((a, b) => b.count - a.count)
      .slice(0, limit)
      .map((item) => ({
        ...item,
        recommendation: `Add a synonym or merchandising rule mapping "${item.query}" to relevant catalog terms.`
      }));
  }

  getSummary(index = null) {
    const queries = index
      ? this.state.analytics.queries.filter((q) => q.index === index)
      : this.state.analytics.queries;
    const events = index
      ? this.state.analytics.events.filter((e) => !e.index || e.index === index)
      : this.state.analytics.events;

    const totalQueries = queries.length;
    const zeroResultQueriesCount = queries.filter((q) => q.normalizedQuery && q.nbHits === 0).length;
    const nonEmptyQueries = queries.filter((q) => q.normalizedQuery);
    const zeroResultRate = nonEmptyQueries.length > 0
      ? Math.round((zeroResultQueriesCount / nonEmptyQueries.length) * 10000) / 100
      : 0;

    const queryIdsWithClick = new Set();
    const queryIdsWithConversion = new Set();
    let clickCount = 0;
    let conversionCount = 0;
    let clickPosSum = 0;
    let clickPosCount = 0;
    let attributedRevenueCents = 0;

    for (const e of events) {
      if (e.type === 'click') {
        clickCount++;
        if (e.queryId) queryIdsWithClick.add(e.queryId);
        if (e.position != null && Number.isFinite(e.position)) {
          clickPosSum += e.position + 1; // 1-based human rank
          clickPosCount++;
        }
      } else if (e.type === 'conversion') {
        conversionCount++;
        attributedRevenueCents += e.revenueCents || 0;
        if (e.queryId) queryIdsWithConversion.add(e.queryId);
      }
    }

    const queriesWithHits = queries.filter((q) => q.nbHits > 0);
    const ctr = queriesWithHits.length > 0
      ? Math.round((queryIdsWithClick.size / queriesWithHits.length) * 10000) / 100
      : 0;
    const conversionRate = queriesWithHits.length > 0
      ? Math.round((queryIdsWithConversion.size / queriesWithHits.length) * 10000) / 100
      : 0;
    const avgClickPosition = clickPosCount > 0 ? Math.round((clickPosSum / clickPosCount) * 100) / 100 : null;

    // Latency percentiles
    const latencies = queries.map((q) => q.processingTimeMs).sort((a, b) => a - b);
    const pct = (p) => {
      if (latencies.length === 0) return 0;
      const idx = Math.min(latencies.length - 1, Math.floor((p / 100) * latencies.length));
      return Math.round(latencies[idx] * 100) / 100;
    };

    // No-click queries (returned results, zero clicks)
    const noClickMap = new Map();
    for (const q of queriesWithHits) {
      if (!q.normalizedQuery || queryIdsWithClick.has(q.queryId)) continue;
      const prev = noClickMap.get(q.normalizedQuery) || { query: q.query, index: q.index, count: 0, avgHits: q.nbHits };
      prev.count += 1;
      noClickMap.set(q.normalizedQuery, prev);
    }
    const noClickQueries = Array.from(noClickMap.values()).sort((a, b) => b.count - a.count).slice(0, 10);

    return {
      index: index || 'all',
      totalQueries,
      zeroResultQueriesCount,
      zeroResultRatePct: zeroResultRate,
      clickCount,
      conversionCount,
      attributedRevenueCents,
      ctrPct: ctr,
      conversionRatePct: conversionRate,
      avgClickPosition,
      latencyMs: {
        p50: pct(50),
        p95: pct(95),
        p99: pct(99)
      },
      topQueries: this.getPopularQueries(index, 12),
      zeroResultQueries: this.getZeroResultQueries(index, 12),
      noClickQueries
    };
  }
}
