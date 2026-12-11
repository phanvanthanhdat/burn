'use strict';

class SseHub {
  constructor() {
    this.clients = new Set();
  }

  addClient(res, meta = {}) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    res.write(': connected to EvidenceForge continuous compliance stream\n\n');
    const entry = { res, meta, connectedAt: Date.now() };
    this.clients.add(entry);
    res.on('close', () => {
      this.clients.delete(entry);
    });
    return entry;
  }

  broadcast(eventName, payload) {
    const data = JSON.stringify({
      event: eventName,
      timestamp: new Date().toISOString(),
      data: payload,
    });
    const frame = `event: ${eventName}\ndata: ${data}\n\n`;
    for (const client of this.clients) {
      try {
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
