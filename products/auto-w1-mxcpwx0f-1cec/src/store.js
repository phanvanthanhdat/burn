'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createInitialState } = require('./seed');

class StateStore {
  constructor(filePath) {
    this.filePath = filePath || path.join(process.cwd(), 'data', 'dcsecforge-state.json');
    this.state = null;
  }

  load() {
    const dir = path.dirname(this.filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    if (fs.existsSync(this.filePath)) {
      try {
        const raw = fs.readFileSync(this.filePath, 'utf8');
        this.state = JSON.parse(raw);
        return this.state;
      } catch {
        // Fallback to fresh seed if corrupted
      }
    }
    this.state = createInitialState();
    this.save();
    return this.state;
  }

  save() {
    if (!this.state) return;
    const dir = path.dirname(this.filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmpPath, this.filePath);
  }
}

module.exports = { StateStore };
