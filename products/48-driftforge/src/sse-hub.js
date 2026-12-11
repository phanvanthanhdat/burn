'use strict';

class SseHub {
  constructor() {
    this.clients = new Set();
  }

  subscribe(req, res, meta = {}) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, connectedAt: new Date().toISOString(), role: meta.role || 'unknown' })}\n\n`);

    const client = { res, meta };
    this.clients.add(client);

    const heartbeat = setInterval(() => {
      try {
        res.write(`: keepalive ${Date.now()}\n\n`);
      } catch {
        this._drop(client, heartbeat);
      }
    }, 20_000);
    if (typeof heartbeat.unref === 'function') heartbeat.unref();

    req.on('close', () => this._drop(client, heartbeat));
    req.on('error', () => this._drop(client, heartbeat));
  }

  _drop(client, heartbeat) {
    clearInterval(heartbeat);
    this.clients.delete(client);
  }

  broadcast(event, data = {}, envSlug = null) {
    const payload = JSON.stringify({ event, timestamp: new Date().toISOString(), data });
    for (const client of this.clients) {
      if (envSlug && Array.isArray(client.meta.allowedEnvSlugs) && !client.meta.allowedEnvSlugs.includes(envSlug)) {
        continue;
      }
      try {
        client.res.write(`event: ${event}\ndata: ${payload}\n\n`);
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

  size() {
    return this.clients.size;
  }
}

module.exports = {
  SseHub
};
