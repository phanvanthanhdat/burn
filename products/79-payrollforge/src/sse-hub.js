'use strict';

class SseHub {
  constructor() {
    this.clients = new Set();
    this.eventCount = 0;
  }

  subscribe(req, res, meta = {}) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      'Connection': 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    const client = { res, meta, connectedAt: new Date().toISOString() };
    this.clients.add(client);
    res.write(`event: connected\ndata: ${JSON.stringify({ status: 'connected', product: 'PayrollForge', connectedAt: client.connectedAt })}\n\n`);
    req.on('close', () => {
      this.clients.delete(client);
    });
    return client;
  }

  broadcast(eventName, payload) {
    this.eventCount += 1;
    const frame = `id: ${this.eventCount}\nevent: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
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
      try { client.res.end(); } catch { /* ignore */ }
    }
    this.clients.clear();
  }
}

module.exports = { SseHub };
