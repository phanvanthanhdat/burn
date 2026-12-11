'use strict';

const fs = require('node:fs');
const path = require('node:path');

class AtomicStore {
  constructor(filePath) {
    this.filePath = filePath || null;
  }

  load() {
    if (!this.filePath) return null;
    if (!fs.existsSync(this.filePath)) return null;
    const raw = fs.readFileSync(this.filePath, 'utf8');
    if (!raw.trim()) return null;
    return JSON.parse(raw);
  }

  save(state) {
    if (!this.filePath) return false;
    const dir = path.dirname(this.filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    const serialized = JSON.stringify(state, null, 2);
    fs.writeFileSync(tmpPath, serialized, 'utf8');
    fs.renameSync(tmpPath, this.filePath);
    return true;
  }
}

module.exports = { AtomicStore };
