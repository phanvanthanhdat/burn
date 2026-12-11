import fs from 'node:fs';
import path from 'node:path';

export class AtomicJsonStore {
  constructor(filePath, initialFactory) {
    this.filePath = filePath;
    this.initialFactory = initialFactory;
    this.state = null;
  }

  load() {
    if (this.filePath && fs.existsSync(this.filePath)) {
      try {
        const raw = fs.readFileSync(this.filePath, 'utf8');
        if (raw.trim()) {
          this.state = JSON.parse(raw);
          return this.state;
        }
      } catch (err) {
        throw new Error(`Failed to parse state file ${this.filePath}: ${err.message}`);
      }
    }
    this.state = this.initialFactory();
    if (this.filePath) {
      this.save();
    }
    return this.state;
  }

  save() {
    if (!this.filePath) return;
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    const serialized = JSON.stringify(this.state, null, 2);
    fs.writeFileSync(tmpPath, serialized, 'utf8');
    try {
      fs.renameSync(tmpPath, this.filePath);
    } catch {
      // Windows fallback when target file is briefly locked by AV/indexer
      fs.copyFileSync(tmpPath, this.filePath);
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // ignore cleanup error
      }
    }
  }
}
