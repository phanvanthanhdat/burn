'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

class AtomicStore {
  constructor(filePath, initialStateFactory) {
    this.filePath = filePath;
    this.initialStateFactory = initialStateFactory;
    this.state = null;
    this.load();
  }

  load() {
    if (this.filePath && fs.existsSync(this.filePath)) {
      const raw = fs.readFileSync(this.filePath, 'utf8');
      this.state = JSON.parse(raw);
      return this.state;
    }
    this.state = this.initialStateFactory();
    this.save();
    return this.state;
  }

  getState() {
    return this.state;
  }

  save() {
    if (!this.filePath) return;
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = `${this.filePath}.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    try {
      fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), 'utf8');
      fs.renameSync(tmp, this.filePath);
    } catch (err) {
      try {
        if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
      } catch {
        // Ignore cleanup errors during failed atomic write
      }
      throw err;
    }
  }

  mutate(fn) {
    const snapshot = JSON.stringify(this.state);
    try {
      const result = fn(this.state);
      this.save();
      return result;
    } catch (err) {
      this.state = JSON.parse(snapshot);
      throw err;
    }
  }
}

module.exports = { AtomicStore };
