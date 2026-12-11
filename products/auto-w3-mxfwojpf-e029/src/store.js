import fs from 'node:fs';
import path from 'node:path';

/**
 * Atomic JSON file-backed state store for PQCForge.
 * Supports persistent disk storage (write temp -> atomic rename) and
 * pure in-memory mode when dataFile is null (for isolated testing).
 */
export class JsonStore {
  constructor(dataFile, initializerFn) {
    this.dataFile = dataFile ? path.resolve(dataFile) : null;
    this.initializerFn = initializerFn;
    this.data = this._load();
  }

  _load() {
    if (this.dataFile && fs.existsSync(this.dataFile)) {
      try {
        const raw = fs.readFileSync(this.dataFile, 'utf8');
        if (raw.trim().length > 0) {
          return JSON.parse(raw);
        }
      } catch {
        const backupPath = `${this.dataFile}.corrupt.${Date.now()}.bak`;
        try {
          fs.copyFileSync(this.dataFile, backupPath);
        } catch {
          // Best-effort backup
        }
      }
    }
    const fresh = this.initializerFn();
    this.data = fresh;
    this.save();
    return fresh;
  }

  save() {
    if (!this.dataFile) return;
    const dir = path.dirname(this.dataFile);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = `${this.dataFile}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.data, null, 2), 'utf8');
    fs.renameSync(tmp, this.dataFile);
  }
}
