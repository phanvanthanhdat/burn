'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { ensureCryptoKeys } = require('./security');

function createEmptyState() {
  const state = {
    version: 1,
    workspace: {
      companyName: 'NovaCloud Revenue Systems, Inc.',
      currency: 'USD',
      fiscalYearStartMonth: 1,
      defaultAmortizationMonths: 36,
      defaultClawbackDays: 90,
      globalFreeze: false,
      globalFreezeReason: null,
      frozenPeriods: {}
    },
    crypto: {},
    apiKeys: [],
    plans: [],
    planAcknowledgments: [],
    reps: [],
    deals: [],
    clawbacks: [],
    payrollRuns: [],
    statements: [],
    asc606Schedules: [],
    journalEntries: [],
    disputes: [],
    waivers: [],
    vaultDocuments: [],
    repPortals: [],
    webhooks: [],
    webhookDeliveries: [],
    radarAlerts: [],
    certificates: [],
    idempotencyKeys: {},
    auditLog: []
  };
  ensureCryptoKeys(state);
  return state;
}

class StateStore {
  constructor(filePath) {
    this.filePath = filePath || null;
    this.state = this._load();
  }

  _load() {
    if (this.filePath && fs.existsSync(this.filePath)) {
      try {
        const raw = fs.readFileSync(this.filePath, 'utf8');
        const parsed = JSON.parse(raw);
        const base = createEmptyState();
        const merged = Object.assign(base, parsed);
        merged.workspace = Object.assign(base.workspace, parsed.workspace || {});
        ensureCryptoKeys(merged);
        return merged;
      } catch (err) {
        throw new Error(`Failed to load CommishForge state from ${this.filePath}: ${err.message}`);
      }
    }
    return createEmptyState();
  }

  save() {
    if (!this.filePath) return;
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmp, this.filePath);
  }
}

module.exports = { StateStore, createEmptyState };
