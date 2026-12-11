'use strict';

class SseHub {
  constructor() {
    this.clients = new Set();
    this.seq = 0;
  }

  addClient(res, filters = {}) {
    const client = {
      res,
      domain: filters.domain || null,
      datasetKey: filters.datasetKey || null,
      connectedAt: Date.now(),
    };
    this.clients.add(client);
    res.on('close', () => {
      this.clients.delete(client);
    });
    return client;
  }

  broadcast(eventName, payload = {}, meta = {}) {
    this.seq += 1;
    const envelope = {
      id: this.seq,
      event: eventName,
      timestamp: new Date().toISOString(),
      payload,
    };
    const wire = `id: ${this.seq}\nevent: ${eventName}\ndata: ${JSON.stringify(envelope)}\n\n`;
    for (const client of this.clients) {
      if (client.domain && meta.domain && client.domain !== meta.domain) continue;
      if (client.datasetKey && meta.datasetKey && client.datasetKey !== meta.datasetKey) continue;
      try {
        client.res.write(wire);
      } catch {
        this.clients.delete(client);
      }
    }
    return envelope;
  }

  closeAll() {
    for (const client of this.clients) {
      try {
        client.res.end();
      } catch {
        // ignore close errors
      }
    }
    this.clients.clear();
  }

  size() {
    return this.clients.size;
  }
}

module.exports = { SseHub };
