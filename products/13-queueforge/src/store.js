import fs from 'node:fs';
import path from 'node:path';
import { computeAuditHash, randomId } from './security.js';
import { buildSeedState } from './seed.js';

export class QueueForgeStore {
  constructor({ dataFile = null, seed = true } = {}) {
    this.dataFile = dataFile;
    this.state = null;
    this.load({ seed });
  }

  load({ seed = true } = {}) {
    if (this.dataFile && fs.existsSync(this.dataFile)) {
      const raw = fs.readFileSync(this.dataFile, 'utf8');
      this.state = JSON.parse(raw);
      this.state.schemaVersion ||= 1;
      this.state.portalSigningSecret ||= randomId('qf_portal_sec');
      this.state.jobSeq ||= (this.state.jobs || []).length;
      this.state.queues ||= [];
      this.state.jobs ||= [];
      this.state.workflows ||= [];
      this.state.schedules ||= [];
      this.state.workers ||= [];
      this.state.tokens ||= [];
      this.state.webhooks ||= [];
      this.state.webhookDeliveries ||= [];
      this.state.auditLog ||= [];
      return;
    }

    this.state = seed
      ? buildSeedState()
      : {
          schemaVersion: 1,
          portalSigningSecret: randomId('qf_portal_sec'),
          jobSeq: 0,
          queues: [],
          jobs: [],
          workflows: [],
          schedules: [],
          workers: [],
          tokens: [],
          webhooks: [],
          webhookDeliveries: [],
          auditLog: []
        };
    this.persist();
  }

  persist() {
    if (!this.dataFile) return;
    const dir = path.dirname(this.dataFile);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = `${this.dataFile}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmp, this.dataFile);
  }

  appendAudit({
    tenantId = null,
    action,
    actor = 'admin',
    resourceType = null,
    resourceId = null,
    summary = '',
    metadata = {}
  }) {
    const log = this.state.auditLog;
    const prevHash = log.length > 0 ? log[log.length - 1].hash : 'GENESIS';
    const entry = {
      seq: log.length + 1,
      id: randomId('aud'),
      ts: new Date().toISOString(),
      tenantId,
      action,
      actor,
      resourceType,
      resourceId,
      summary: String(summary || '').slice(0, 300),
      metadata,
      prevHash
    };
    entry.hash = computeAuditHash(entry, prevHash);
    log.push(entry);
    this.persist();
    return entry;
  }
}
