'use strict';

class SseHub {
  constructor() {
    this.clients = new Set();
  }

  subscribe(req, res, { role = 'observer', stakeholderScope = null } = {}) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    const client = { res, role, stakeholderScope };
    this.clients.add(client);
    res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, connectedAt: new Date().toISOString() })}\n\n`);

    const keepalive = setInterval(() => {
      try {
        res.write(': ping\n\n');
      } catch (_) {
        clearInterval(keepalive);
        this.clients.delete(client);
      }
    }, 25000);
    keepalive.unref();

    req.on('close', () => {
      clearInterval(keepalive);
      this.clients.delete(client);
    });
  }

  broadcast(event, data = {}) {
    const payload = `event: ${event}\ndata: ${JSON.stringify({ event, timestamp: new Date().toISOString(), data })}\n\n`;
    for (const client of this.clients) {
      if (client.stakeholderScope && data && data.stakeholderId && client.stakeholderScope !== data.stakeholderId) {
        continue;
      }
      try {
        client.res.write(payload);
      } catch (_) {
        this.clients.delete(client);
      }
    }
  }

  closeAll() {
    for (const client of this.clients) {
      try {
        client.res.end();
      } catch (_) {
        // ignore
      }
    }
    this.clients.clear();
  }
}

module.exports = { SseHub };
