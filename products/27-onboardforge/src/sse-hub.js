'use strict';

class SseHub {
  constructor() {
    this.clients = new Set();
  }

  addClient(res, filter = {}) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, ts: new Date().toISOString() })}\n\n`);
    const client = { res, filter };
    this.clients.add(client);
    res.on('close', () => {
      this.clients.delete(client);
    });
    return client;
  }

  broadcast(event, data, workspaceId = null) {
    const payload = `event: ${event}\ndata: ${JSON.stringify({
      event,
      workspaceId,
      ts: new Date().toISOString(),
      data
    })}\n\n`;
    for (const client of this.clients) {
      if (client.filter.workspaceId && workspaceId && client.filter.workspaceId !== workspaceId) {
        continue;
      }
      if (client.filter.planId && data && data.planId && client.filter.planId !== data.planId) {
        continue;
      }
      try {
        client.res.write(payload);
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
