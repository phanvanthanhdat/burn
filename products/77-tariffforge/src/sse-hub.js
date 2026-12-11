'use strict';

class SseHub {
  constructor() {
    this.clients = new Set();
  }

  addClient(res, meta = {}) {
    const client = { res, meta, connectedAt: new Date().toISOString() };
    this.clients.add(client);
    res.write(`event: connected\ndata: ${JSON.stringify({ status: 'connected', ts: client.connectedAt })}\n\n`);
    res.on('close', () => {
      this.clients.delete(client);
    });
    return client;
  }

  broadcast(eventType, payload) {
    const frame = `event: ${eventType}\ndata: ${JSON.stringify({ type: eventType, ts: new Date().toISOString(), data: payload })}\n\n`;
    for (const client of this.clients) {
      try {
        if (client.meta.importerIds && Array.isArray(client.meta.importerIds) && client.meta.importerIds.length > 0) {
          const evImporter = payload && payload.importerId;
          if (evImporter && !client.meta.importerIds.includes(evImporter)) {
            continue;
          }
        }
        client.res.write(frame);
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
        // ignore close errors
      }
    }
    this.clients.clear();
  }
}

module.exports = { SseHub };
