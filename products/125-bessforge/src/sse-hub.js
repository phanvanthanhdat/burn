'use strict';

class SseHub {
  constructor(options = {}) {
    this.clients = new Set();
    this.maxClients = Math.max(1, Number(options.maxClients || 200));
    this.heartbeatMs = Math.max(5000, Number(options.heartbeatMs || 25000));
    this._timer = setInterval(() => {
      for (const client of this.clients) {
        try {
          client.res.write(': keepalive\n\n');
        } catch {
          this.clients.delete(client);
        }
      }
    }, this.heartbeatMs);
    if (typeof this._timer.unref === 'function') {
      this._timer.unref();
    }
  }

  addClient(res, actor) {
    if (this.clients.size >= this.maxClients) {
      const oldest = this.clients.values().next().value;
      if (oldest) {
        try {
          oldest.res.end();
        } catch {
          // ignore
        }
        this.clients.delete(oldest);
      }
    }
    const client = { res, actor };
    this.clients.add(client);
    res.write(
      `event: connected\ndata: ${JSON.stringify({ ok: true, ts: new Date().toISOString(), role: actor.role })}\n\n`
    );
    res.on('close', () => {
      this.clients.delete(client);
    });
    return client;
  }

  broadcast(eventName, payload, regionScope = 'ALL') {
    const data = `event: ${eventName}\ndata: ${JSON.stringify({ event: eventName, ts: new Date().toISOString(), data: payload })}\n\n`;
    for (const client of this.clients) {
      const scope = client.actor && client.actor.regionScope ? client.actor.regionScope : 'ALL';
      if (
        scope !== 'ALL' &&
        regionScope !== 'ALL' &&
        String(scope).toUpperCase() !== String(regionScope).toUpperCase()
      ) {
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
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
    for (const client of this.clients) {
      try {
        client.res.end();
      } catch {
        // ignore closed sockets
      }
    }
    this.clients.clear();
  }
}

module.exports = { SseHub };
