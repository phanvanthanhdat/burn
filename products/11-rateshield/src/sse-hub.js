/**
 * RateShield Real-Time Server-Sent Events (SSE) Hub
 * Streams live rate-limit decisions, credit ledger movements, metering events, and alert webhooks.
 */

export class SseHub {
  constructor() {
    this.clients = new Set();
  }

  subscribe(req, res, { tenantId = '*' } = {}) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    });

    const client = { res, tenantId: tenantId || '*' };
    this.clients.add(client);

    res.write(`event: connected\ndata: ${JSON.stringify({ status: 'connected', tenantId: client.tenantId, timestamp: new Date().toISOString() })}\n\n`);

    const heartbeat = setInterval(() => {
      try {
        res.write(`: heartbeat ${Date.now()}\n\n`);
      } catch {
        clearInterval(heartbeat);
        this.clients.delete(client);
      }
    }, 20000);
    heartbeat.unref?.();

    req.on('close', () => {
      clearInterval(heartbeat);
      this.clients.delete(client);
    });
  }

  broadcast(eventName, payload, tenantId = null) {
    const serialized = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const client of this.clients) {
      if (client.tenantId !== '*' && tenantId && client.tenantId !== tenantId) continue;
      try {
        client.res.write(serialized);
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
        // ignore close error
      }
    }
    this.clients.clear();
  }

  get subscriberCount() {
    return this.clients.size;
  }
}
