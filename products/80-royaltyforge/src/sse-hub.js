'use strict';

class SseHub {
  constructor() {
    this.clients = new Set();
  }

  addClient(res, meta = {}) {
    const client = { res, meta };
    this.clients.add(client);
    res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, connectedAt: new Date().toISOString() })}\n\n`);
    res.on('close', () => {
      this.clients.delete(client);
    });
    return client;
  }

  broadcast(eventName, payload) {
    const data = JSON.stringify({
      event: eventName,
      ts: new Date().toISOString(),
      data: payload,
    });
    for (const client of this.clients) {
      try {
        client.res.write(`event: ${eventName}\ndata: ${data}\n\n`);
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
        // ignore closed sockets
      }
    }
    this.clients.clear();
  }
}

module.exports = { SseHub };
