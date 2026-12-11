import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

export function createEmptyState() {
  return {
    schemaVersion: 1,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    portalSigningSecret: crypto.randomBytes(32).toString('hex'),
    slaTargets: {
      P1: { ackMinutes: 5, resolveMinutes: 60 },
      P2: { ackMinutes: 15, resolveMinutes: 240 },
      P3: { ackMinutes: 60, resolveMinutes: 1440 },
      P4: { ackMinutes: 240, resolveMinutes: 4320 }
    },
    teams: [],
    responders: [],
    services: [],
    schedules: [],
    overrides: [],
    escalationPolicies: [],
    routingRules: [],
    maintenanceWindows: [],
    alerts: [],
    incidents: [],
    postmortems: [],
    webhooks: [],
    webhookDeliveries: [],
    apiTokens: [],
    auditLog: [],
    counters: {
      incidentSeq: 0,
      alertsIngested: 0,
      alertsDeduplicated: 0,
      alertsSuppressed: 0,
      escalationsTriggered: 0,
      notificationsDispatched: 0
    }
  };
}

export class StateStore {
  constructor(filePath = null) {
    this.filePath = filePath;
    this.state = createEmptyState();
    if (filePath) {
      this.load();
    }
  }

  load() {
    if (!this.filePath) return this.state;
    if (fs.existsSync(this.filePath)) {
      const raw = fs.readFileSync(this.filePath, 'utf8');
      const parsed = JSON.parse(raw);
      this.state = {
        ...createEmptyState(),
        ...parsed,
        slaTargets: {
          ...createEmptyState().slaTargets,
          ...(parsed.slaTargets || {})
        },
        counters: {
          ...createEmptyState().counters,
          ...(parsed.counters || {})
        }
      };
    }
    return this.state;
  }

  save() {
    this.state.updatedAt = new Date().toISOString();
    if (!this.filePath) return;
    const dir = path.dirname(this.filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    const payload = JSON.stringify(this.state, null, 2);
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpPath, payload, 'utf8');
    try {
      fs.renameSync(tmpPath, this.filePath);
    } catch {
      fs.writeFileSync(this.filePath, payload, 'utf8');
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // Ignore cleanup race on Windows
      }
    }
  }

  isEmpty() {
    return (
      this.state.services.length === 0 &&
      this.state.responders.length === 0 &&
      this.state.schedules.length === 0
    );
  }
}
