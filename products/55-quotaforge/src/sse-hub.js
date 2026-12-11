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
      'X-Accel-Buffering': 'no',
    });
    res.write(': connected to QuotaForge real-time entitlement stream\n\n');
    const entry = {
      res,
      meta,
      tenantFilter: meta.tenantId || null,
      connectedAt: Date.now(),
    };
    this.clients.add(entry);
    res.on('close', () => {
      this.clients.delete(entry);
    });
    return entry;
  }

  broadcast(eventName, payload) {
    const data = JSON.stringify({
      event: eventName,
      timestamp: new Date().toISOString(),
      data: payload,
    });
    const frame = `event: ${eventName}\ndata: ${data}\n\n`;
    const eventTenantId = payload && typeof payload === 'object' ? payload.tenantId || null : null;

    for (const client of this.clients) {
      if (client.tenantFilter && eventTenantId && client.tenantFilter !== eventTenantId) {
        continue;
      }
      try {
        client.res.write(frame);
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
