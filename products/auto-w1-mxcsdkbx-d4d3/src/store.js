import fs from 'node:fs';
import path from 'node:path';
import { buildSeedState } from './seed.js';

/**
 * Crash-Resilient Atomic JSON File Store (Write-Temp-Rename).
 * Supports both in-memory mode (for ephemeral tests) and disk persistence.
 */

export class DataStore {
  constructor(options = {}) {
    this.filePath = options.filePath || null;
    this.seedOptions = options.seedOptions || {};
    this.data = this._loadOrSeed();
  }

  _loadOrSeed() {
    if (this.filePath && fs.existsSync(this.filePath)) {
      try {
        const raw = fs.readFileSync(this.filePath, 'utf8');
        const parsed = JSON.parse(raw);
        if (parsed && parsed.meta && Array.isArray(parsed.facilities)) {
          return parsed;
        }
      } catch {
        // Fall through to fresh seed if file is corrupt/empty
      }
    }
    const seeded = buildSeedState(this.seedOptions);
    if (this.filePath) {
      this._persistSync(seeded);
    }
    return seeded;
  }

  _persistSync(state = this.data) {
    if (!this.filePath) return;
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(state, null, 2), 'utf8');
    fs.renameSync(tmp, this.filePath);
  }

  save() {
    this._persistSync(this.data);
  }

  getActiveSigningKey() {
    return this.data.signingKeys.find((k) => k.status === 'active') || this.data.signingKeys[0];
  }

  getJwks() {
    return {
      keys: this.data.signingKeys.map((k) => ({
        ...k.publicJwk,
        status: k.status,
        createdAt: k.createdAt,
      })),
    };
  }
}
