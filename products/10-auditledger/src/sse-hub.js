export class SseHub {
  constructor() {
    this.clients = new Set();
    this.heartbeatTimer = setInterval(() => {
      for (const client of this.clients) {
        try {
          client.res.write(': heartbeat\n\n');
        } catch {
          this.clients.delete(client);
        }
      }
    }, 20_000);
    if (this.heartbeatTimer.unref) this.heartbeatTimer.unref();
  }

  subscribe(res, { tenantId = '*' } = {}) {
    res.writeHead(200, {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-transform',
      connection: 'keep-alive',
      'x-accel-buffering': 'no'
    });
    const client = { res, tenantId: tenantId || '*' };
    this.clients.add(client);
    res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, tenantId: client.tenantId, connectedAt: new Date().toISOString() })}\n\n`);
    res.on('close', () => {
      this.clients.delete(client);
    });
    return client;
  }

  broadcast(eventName, payload, tenantId = '*') {
    const serialized = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const client of this.clients) {
      if (client.tenantId !== '*' && tenantId !== '*' && client.tenantId !== tenantId) {
        continue;
      }
      try {
        client.res.write(serialized);
      } catch {
        this.clients.delete(client);
      }
    }
  }

  size() {
    return this.clients.size;
  }

  closeAll() {
    clearInterval(this.heartbeatTimer);
    for (const client of this.clients) {
      try {
        client.res.end();
      } catch {
        // ignore
      }
    }
    this.clients.clear();
  }
}
