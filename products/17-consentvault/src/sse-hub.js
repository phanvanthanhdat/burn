export class SseHub {
  constructor() {
    this.clients = new Set();
  }

  addClient(res, filter = {}) {
    const client = { res, filter, id: `sse_${Date.now()}_${Math.random().toString(36).slice(2, 8)}` };
    this.clients.add(client);
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ id: client.id, ts: new Date().toISOString() })}\n\n`);

    const keepAlive = setInterval(() => {
      try {
        res.write(`: heartbeat ${Date.now()}\n\n`);
      } catch {
        this.removeClient(client);
      }
    }, 20000);
    if (typeof keepAlive.unref === 'function') keepAlive.unref();
    client.keepAlive = keepAlive;

    res.on('close', () => this.removeClient(client));
    res.on('error', () => this.removeClient(client));
    return client;
  }

  removeClient(client) {
    if (client.keepAlive) {
      clearInterval(client.keepAlive);
      client.keepAlive = null;
    }
    this.clients.delete(client);
  }

  broadcast(eventName, payload, scope = {}) {
    const serialized = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const client of this.clients) {
      if (client.filter.siteId && scope.siteId && client.filter.siteId !== scope.siteId) {
        continue;
      }
      if (client.filter.subjectId && scope.subjectId && client.filter.subjectId !== scope.subjectId) {
        continue;
      }
      try {
        client.res.write(serialized);
      } catch {
        this.removeClient(client);
      }
    }
  }

  closeAll() {
    for (const client of Array.from(this.clients)) {
      if (client.keepAlive) clearInterval(client.keepAlive);
      try {
        client.res.end();
      } catch {
        // ignore
      }
      this.clients.delete(client);
    }
  }

  get clientCount() {
    return this.clients.size;
  }
}
