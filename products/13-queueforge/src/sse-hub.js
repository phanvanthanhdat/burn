export class SseHub {
  constructor() {
    this.clients = new Set();
    this.keepAliveTimer = setInterval(() => {
      for (const client of this.clients) {
        try {
          client.res.write(': keepalive\n\n');
        } catch {
          this.remove(client);
        }
      }
    }, 25000);
    this.keepAliveTimer.unref?.();
  }

  add(res, { tenantId = null, queue = null } = {}) {
    res.writeHead(200, {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-transform',
      connection: 'keep-alive',
      'x-accel-buffering': 'no'
    });
    const client = { res, tenantId, queue };
    this.clients.add(client);
    res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, ts: new Date().toISOString() })}\n\n`);
    res.on('close', () => this.remove(client));
    return client;
  }

  remove(client) {
    this.clients.delete(client);
  }

  broadcast(event, data, { tenantId = null, queue = null } = {}) {
    const payload = `event: ${event}\ndata: ${JSON.stringify({ event, ts: new Date().toISOString(), ...data })}\n\n`;
    for (const client of this.clients) {
      if (client.tenantId && tenantId && client.tenantId !== tenantId) continue;
      if (client.queue && queue && client.queue !== queue) continue;
      try {
        client.res.write(payload);
      } catch {
        this.remove(client);
      }
    }
  }

  closeAll() {
    clearInterval(this.keepAliveTimer);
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
