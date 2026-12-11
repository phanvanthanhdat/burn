'use strict';

const { evaluateSloFull, syncMwmbrAlerts } = require('./slo-engine');
const { evaluateSlaContract } = require('./sla-engine');
const { dispatchWebhookEvent } = require('./webhook-engine');

const COOLDOWN_MS = 24 * 3_600_000;

function isCooledDown(store, key, nowMs, force) {
  if (force) return true;
  const last = store.state.sweepState.cooldowns[key];
  if (!last) return true;
  return nowMs - Date.parse(last) >= COOLDOWN_MS;
}

function markCooldown(store, key, nowMs) {
  store.state.sweepState.cooldowns[key] = new Date(nowMs).toISOString();
}

async function runRadarSweep(
  store,
  { force = false, actor = 'system', nowMs = Date.now(), allowLocalTestWebhooks = false } = {}
) {
  const triggeredEvents = [];
  const sloSummaries = [];
  const slaSummaries = [];

  for (const slo of store.state.slos) {
    const ev = evaluateSloFull(store, slo, nowMs);
    const sync = syncMwmbrAlerts(store, slo, ev, nowMs);
    sloSummaries.push({
      sloId: slo.id,
      serviceSlug: slo.serviceSlug,
      name: slo.name,
      status: ev.budget.status,
      budgetRemainingPercent: ev.budget.budgetRemainingPercent,
      firingTiers: ev.mwmbr.firingTiers.length
    });

    for (const alrt of sync.opened) {
      const ck = `slo:${slo.id}:burn:${alrt.tierId}`;
      if (isCooledDown(store, ck, nowMs, force)) {
        markCooldown(store, ck, nowMs);
        triggeredEvents.push({
          event: 'burn.firing',
          payload: {
            alertId: alrt.id,
            sloId: slo.id,
            serviceSlug: slo.serviceSlug,
            severity: alrt.severity,
            tierName: alrt.tierName,
            longBurnRate: alrt.longBurnRate,
            shortBurnRate: alrt.shortBurnRate,
            budgetRemainingPercent: ev.budget.budgetRemainingPercent
          }
        });
      }
    }

    for (const res of sync.resolved) {
      triggeredEvents.push({
        event: 'burn.resolved',
        payload: {
          alertId: res.id,
          sloId: slo.id,
          serviceSlug: slo.serviceSlug,
          tierName: res.tierName
        }
      });
    }

    if (ev.budget.exhausted) {
      const ck = `slo:${slo.id}:exhausted`;
      if (isCooledDown(store, ck, nowMs, force)) {
        markCooldown(store, ck, nowMs);
        triggeredEvents.push({
          event: 'budget.exhausted',
          payload: {
            sloId: slo.id,
            serviceSlug: slo.serviceSlug,
            sloName: slo.name,
            currentSliPercent: ev.budget.currentSliPercent,
            targetPercent: slo.targetPercent,
            budgetRemainingPercent: ev.budget.budgetRemainingPercent
          }
        });
      }
    }
  }

  for (const contract of store.state.slaContracts) {
    const ev = evaluateSlaContract(store, contract, nowMs);
    slaSummaries.push({
      contractId: contract.id,
      customerName: contract.customerName,
      status: ev.status,
      compositeAttainmentPercent: ev.compositeAttainmentPercent,
      creditCents: ev.creditCents
    });

    if (ev.status === 'BREACHED') {
      const ck = `sla:${contract.id}:breached`;
      if (isCooledDown(store, ck, nowMs, force)) {
        markCooldown(store, ck, nowMs);
        triggeredEvents.push({
          event: 'sla.breached',
          payload: {
            contractId: contract.id,
            customerName: contract.customerName,
            compositeAttainmentPercent: ev.compositeAttainmentPercent,
            guaranteedSlaPercent: contract.guaranteedSlaPercent,
            creditPercent: ev.creditPercent,
            creditCents: ev.creditCents
          }
        });
      }
    } else if (ev.status === 'NEAR_BREACH') {
      const ck = `sla:${contract.id}:near_breach`;
      if (isCooledDown(store, ck, nowMs, force)) {
        markCooldown(store, ck, nowMs);
        triggeredEvents.push({
          event: 'sla.near_breach',
          payload: {
            contractId: contract.id,
            customerName: contract.customerName,
            compositeAttainmentPercent: ev.compositeAttainmentPercent,
            headroomMinutes: ev.headroomMinutes,
            headroomPercent: ev.headroomPercent
          }
        });
      }
    }
  }

  let webhookDispatches = 0;
  for (const item of triggeredEvents) {
    const res = await dispatchWebhookEvent(store, item.event, item.payload, { allowLocalTestWebhooks });
    webhookDispatches += res.length;
  }

  store.state.sweepState.lastSweepAt = new Date(nowMs).toISOString();
  store.appendAudit({
    action: 'radar.sweep_executed',
    actor,
    resourceType: 'workspace',
    resourceId: store.state.workspace.id,
    details: {
      force,
      slosEvaluated: sloSummaries.length,
      slasEvaluated: slaSummaries.length,
      triggeredCount: triggeredEvents.length,
      webhookDispatches
    }
  });
  store.save();

  return {
    sweptAt: store.state.sweepState.lastSweepAt,
    force,
    slosEvaluated: sloSummaries.length,
    slasEvaluated: slaSummaries.length,
    triggeredCount: triggeredEvents.length,
    webhookDispatches,
    triggeredEvents,
    sloSummaries,
    slaSummaries
  };
}

module.exports = {
  runRadarSweep
};
