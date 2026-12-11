'use strict';

class SseHub {
  constructor() {
    this.clients = new Set();
  }

  addClient(res, filter = {}) {
    const client = { res, filter };
    this.clients.add(client);
    res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, connectedAt: new Date().toISOString() })}\n\n`);
    res.on('close', () => {
      this.clients.delete(client);
    });
    return client;
  }

  broadcast(eventName, payload) {
    const serialized = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const client of this.clients) {
      if (client.filter && client.filter.programId && payload && payload.programId && client.filter.programId !== payload.programId) {
        continue;
      }
      if (client.filter && client.filter.researcherId && payload && payload.researcherId && client.filter.researcherId !== payload.researcherId) {
        continue;
      }
      try {
        client.res.write(serialized);
      } catch {
        this.clients.delete(client);
      }
    }
  }

  closeAll() {
    for (const client of this.clients) {
      try {
        client.res.end();
      } catch {
        // ignore close error
      }
    }
    this.clients.clear();
  }
}

module.exports = { SseHub };
