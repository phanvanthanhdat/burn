'use strict';

const fs = require('node:fs');
const path = require('node:path');

class AtomicJsonStore {
  constructor(filePath, initializer) {
    this.filePath = filePath;
    this.initializer = initializer;
    this.state = null;
  }

  load() {
    if (this.filePath && fs.existsSync(this.filePath)) {
      const raw = fs.readFileSync(this.filePath, 'utf8');
      this.state = JSON.parse(raw);
      return this.state;
    }
    this.state = this.initializer();
    if (this.filePath) {
      this.save();
    }
    return this.state;
  }

  save() {
    if (!this.filePath) return;
    const dir = path.dirname(this.filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2, 8)}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmpPath, this.filePath);
  }
}

module.exports = { AtomicJsonStore };
