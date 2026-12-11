'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

class AtomicStore {
  constructor(filePath, initialFactory) {
    this.filePath = filePath ? path.resolve(filePath) : null;
    this.initialFactory = typeof initialFactory === 'function' ? initialFactory : () => ({});
    this.state = null;
    this._load();
  }

  _load() {
    if (this.filePath && fs.existsSync(this.filePath)) {
      const raw = fs.readFileSync(this.filePath, 'utf8');
      this.state = JSON.parse(raw);
      return;
    }
    this.state = this.initialFactory();
    if (this.filePath) {
      this.persist();
    }
  }

  getState() {
    return this.state;
  }

  persist() {
    if (!this.filePath) return;
    const dir = path.dirname(this.filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    const tmp = `${this.filePath}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmp, this.filePath);
  }

  mutate(fn) {
    const result = fn(this.state);
    this.persist();
    return result;
  }
}

module.exports = { AtomicStore };
