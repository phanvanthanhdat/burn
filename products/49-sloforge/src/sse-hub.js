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
    const client = { res, meta };
    this.clients.add(client);
    this.sendToClient(client, 'connected', {
      status: 'connected',
      timestamp: new Date().toISOString()
    });

    const heartbeat = setInterval(() => {
      if (res.writableEnded) {
        clearInterval(heartbeat);
        this.clients.delete(client);
        return;
      }
      try {
        res.write(': heartbeat\n\n');
      } catch {
        clearInterval(heartbeat);
        this.clients.delete(client);
      }
    }, 25000);
    if (typeof heartbeat.unref === 'function') heartbeat.unref();

    res.on('close', () => {
      clearInterval(heartbeat);
      this.clients.delete(client);
    });
    return client;
  }

  sendToClient(client, event, payload) {
    if (client.res.writableEnded) {
      this.clients.delete(client);
      return;
    }
    try {
      client.res.write(`event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`);
    } catch {
      this.clients.delete(client);
    }
  }

  broadcast(event, payload) {
    for (const client of Array.from(this.clients)) {
      this.sendToClient(client, event, {
        ...payload,
        emittedAt: new Date().toISOString()
      });
    }
  }

  closeAll() {
    for (const client of Array.from(this.clients)) {
      try {
        client.res.end();
      } catch {
        // ignore close error
      }
      this.clients.delete(client);
    }
  }
}

module.exports = { SseHub };
