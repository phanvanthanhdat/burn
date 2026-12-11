export class SseHub {
  constructor() {
    this.clients = new Set();
  }

  subscribe(req, res, filter = {}) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ ts: new Date().toISOString(), status: 'connected' })}\n\n`);

    const client = { res, tenantId: filter.tenantId || null };
    this.clients.add(client);

    const heartbeat = setInterval(() => {
      try {
        res.write(`: heartbeat ${Date.now()}\n\n`);
      } catch {
        this.clients.delete(client);
        clearInterval(heartbeat);
      }
    }, 20_000);
    heartbeat.unref?.();

    req.on('close', () => {
      clearInterval(heartbeat);
      this.clients.delete(client);
    });
  }

  broadcast(eventName, payload) {
    const data = `event: ${eventName}\ndata: ${JSON.stringify({ ...payload, ts: payload?.ts || new Date().toISOString() })}\n\n`;
    for (const client of this.clients) {
      if (client.tenantId && payload?.tenantId && client.tenantId !== payload.tenantId) {
        continue;
      }
      try {
        client.res.write(data);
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
        // ignore
      }
    }
    this.clients.clear();
  }
}
