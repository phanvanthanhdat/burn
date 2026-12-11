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
      'X-Accel-Buffering': 'no'
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, connectedAt: new Date().toISOString() })}\n\n`);
    const entry = { res, meta };
    this.clients.add(entry);

    const heartbeat = setInterval(() => {
      try {
        res.write(': heartbeat\n\n');
      } catch {
        this.removeClient(entry, heartbeat);
      }
    }, 25000);
    if (typeof heartbeat.unref === 'function') {
      heartbeat.unref();
    }

    res.on('close', () => {
      this.removeClient(entry, heartbeat);
    });
    return entry;
  }

  removeClient(entry, heartbeat = null) {
    if (heartbeat) clearInterval(heartbeat);
    this.clients.delete(entry);
  }

  broadcast(eventName, payload) {
    const line = `event: ${eventName}\ndata: ${JSON.stringify({
      event: eventName,
      timestamp: new Date().toISOString(),
      data: payload
    })}\n\n`;
    for (const client of this.clients) {
      try {
        client.res.write(line);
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
