import fs from 'node:fs';
import path from 'node:path';

export class AtomicJsonStore {
  constructor(filePath, initialStateFactory) {
    this.filePath = filePath;
    this.initialStateFactory = initialStateFactory;
    this.state = null;
  }

  load() {
    if (!this.filePath) {
      this.state = this.initialStateFactory();
      return this.state;
    }
    try {
      if (fs.existsSync(this.filePath)) {
        const raw = fs.readFileSync(this.filePath, 'utf8');
        if (raw && raw.trim()) {
          this.state = JSON.parse(raw);
          return this.state;
        }
      }
    } catch {
      // Fall back to fresh state if persisted file is corrupted
    }
    this.state = this.initialStateFactory();
    this.save();
    return this.state;
  }

  save() {
    if (!this.filePath || !this.state) return;
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    const serialized = JSON.stringify(this.state, null, 2);
    fs.writeFileSync(tmpPath, serialized, 'utf8');
    fs.renameSync(tmpPath, this.filePath);
  }
}
