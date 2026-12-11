export class SseHub {
  constructor() {
    this.clients = new Set();
    this.heartbeatTimer = null;
  }

  startHeartbeat(intervalMs = 25_000) {
    if (this.heartbeatTimer) return;
    this.heartbeatTimer = setInterval(() => {
      for (const client of this.clients) {
        try {
          client.res.write(': heartbeat\n\n');
        } catch {
          this.clients.delete(client);
        }
      }
    }, intervalMs);
    this.heartbeatTimer.unref?.();
  }

  addClient(res, filter = {}) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    const client = { res, filter };
    this.clients.add(client);
    res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, connectedAt: new Date().toISOString() })}\n\n`);
    res.on('close', () => {
      this.clients.delete(client);
    });
    return client;
  }

  broadcast(eventName, payload) {
    const serialized = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const client of this.clients) {
      if (client.filter?.serviceId && payload?.incident?.serviceId && client.filter.serviceId !== payload.incident.serviceId) {
        continue;
      }
      try {
        client.res.write(serialized);
      } catch {
        this.clients.delete(client);
      }
    }
  }

  closeAll() {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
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
