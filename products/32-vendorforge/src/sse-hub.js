'use strict';

class SseHub {
  constructor() {
    this.clients = new Set();
  }

  subscribe(res, meta = {}) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ ts: new Date().toISOString(), ...meta })}\n\n`);
    const client = { res, meta };
    this.clients.add(client);
    const heartbeat = setInterval(() => {
      try {
        res.write(`: heartbeat ${Date.now()}\n\n`);
      } catch {
        this.unsubscribe(client, heartbeat);
      }
    }, 25000);
    if (heartbeat.unref) heartbeat.unref();
    client.heartbeat = heartbeat;
    res.on('close', () => this.unsubscribe(client, heartbeat));
    return client;
  }

  unsubscribe(client, heartbeat) {
    if (heartbeat) clearInterval(heartbeat);
    if (client && client.heartbeat) clearInterval(client.heartbeat);
    this.clients.delete(client);
  }

  broadcast(event, data) {
    const payload = `event: ${event}\ndata: ${JSON.stringify({ event, ts: new Date().toISOString(), ...data })}\n\n`;
    for (const client of Array.from(this.clients)) {
      try {
        client.res.write(payload);
      } catch {
        this.unsubscribe(client);
      }
    }
  }

  closeAll() {
    for (const client of Array.from(this.clients)) {
      try {
        if (client.heartbeat) clearInterval(client.heartbeat);
        client.res.end();
      } catch {
        // ignore close errors
      }
      this.clients.delete(client);
    }
  }
}

module.exports = { SseHub };
