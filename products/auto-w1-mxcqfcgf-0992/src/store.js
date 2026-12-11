'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

class StateStore {
  constructor({ dataDir, createInitialState }) {
    this.dataDir = dataDir;
    this.filePath = path.join(dataDir, 'solarsecforge-state.json');
    this.createInitialState = createInitialState;
    this.state = null;
  }

  load() {
    fs.mkdirSync(this.dataDir, { recursive: true });
    if (fs.existsSync(this.filePath)) {
      const raw = fs.readFileSync(this.filePath, 'utf8');
      this.state = JSON.parse(raw);
    } else {
      this.state = this.createInitialState();
      this.save();
    }
    return this.state;
  }

  save() {
    fs.mkdirSync(this.dataDir, { recursive: true });
    const tmp = `${this.filePath}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmp, this.filePath);
  }
}

module.exports = { StateStore };
