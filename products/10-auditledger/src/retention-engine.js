export function getActiveLegalHoldsForTenant(store, tenantId, nowMs = Date.now()) {
  return store.listLegalHolds({ tenantId }).filter((h) => {
    if (!h.active) return false;
    if (h.expiresAt && new Date(h.expiresAt).getTime() <= nowMs) return false;
    return true;
  });
}

export function isEventProtectedByHold(eventRecord, activeHolds) {
  if (!activeHolds || activeHolds.length === 0) return null;
  for (const hold of activeHolds) {
    if (hold.scope === 'tenant') return hold;
    if (hold.scope === 'target' && hold.targetId && eventRecord.target?.id === hold.targetId) {
      return hold;
    }
    if (hold.scope === 'actor' && hold.actorId && (eventRecord.actor?.id === hold.actorId || eventRecord.actor?.email === hold.actorId)) {
      return hold;
    }
  }
  return null;
}

export function runRetentionSweep(store, { tenantId = null, dryRun = true, nowIso = null, actor = 'system:retention' } = {}) {
  const nowMs = nowIso && Number.isFinite(new Date(nowIso).getTime()) ? new Date(nowIso).getTime() : Date.now();
  const tenants = tenantId
    ? [store.findTenantById(tenantId)].filter(Boolean)
    : store.listTenants();

  const summary = {
    dryRun: Boolean(dryRun),
    evaluatedAt: new Date(nowMs).toISOString(),
    tenantsEvaluated: tenants.length,
    totalEligible: 0,
    totalPurged: 0,
    totalProtectedByLegalHold: 0,
    perTenant: []
  };

  for (const tenant of tenants) {
    const retentionDays = Math.max(1, Number(tenant.retentionDays || 365));
    const cutoffMs = nowMs - retentionDays * 86_400_000;
    const activeHolds = getActiveLegalHoldsForTenant(store, tenant.id, nowMs);
    const events = store.listTenantEventsRaw(tenant.id);

    const eligibleIds = [];
    let protectedCount = 0;

    for (const ev of events) {
      const evMs = new Date(ev.occurredAt || ev.receivedAt).getTime();
      if (evMs >= cutoffMs) continue;

      const hold = isEventProtectedByHold(ev, activeHolds);
      if (hold) {
        protectedCount += 1;
      } else {
        eligibleIds.push(ev.id);
      }
    }

    let purgedCount = 0;
    if (!dryRun && eligibleIds.length > 0) {
      purgedCount = store.purgeTenantEvents(tenant.id, eligibleIds, {
        actor,
        retentionDays,
        cutoffIso: new Date(cutoffMs).toISOString()
      });
    }

    summary.totalEligible += eligibleIds.length;
    summary.totalPurged += purgedCount;
    summary.totalProtectedByLegalHold += protectedCount;

    summary.perTenant.push({
      tenantId: tenant.id,
      tenantName: tenant.name,
      retentionDays,
      cutoffIso: new Date(cutoffMs).toISOString(),
      activeLegalHolds: activeHolds.length,
      eligibleForPurge: eligibleIds.length,
      purged: purgedCount,
      protectedByLegalHold: protectedCount
    });
  }

  return summary;
}
