'use strict';

class SseHub {
  constructor(options = {}) {
    this.clients = new Set();
    this.keepAliveMs = Number(options.keepAliveMs) > 0 ? Number(options.keepAliveMs) : 25000;
    this._eventSeq = 0;
    this._keepAliveTimer = setInterval(() => {
      this._sendKeepAlive();
    }, this.keepAliveMs);
    if (typeof this._keepAliveTimer.unref === 'function') {
      this._keepAliveTimer.unref();
    }
  }

  addClient(req, res, meta = {}) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      'Connection': 'keep-alive',
      'X-Accel-Buffering': 'no',
      'X-Content-Type-Options': 'nosniff',
    });

    const client = {
      id: `sse_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`,
      res,
      meta: { ...meta },
      connectedAt: new Date().toISOString(),
    };

    this.clients.add(client);

    const cleanup = () => {
      this.clients.delete(client);
    };

    if (req && typeof req.on === 'function') {
      req.on('close', cleanup);
      req.on('aborted', cleanup);
    }
    if (res && typeof res.on === 'function') {
      res.on('close', cleanup);
      res.on('error', cleanup);
    }

    const connectedPayload = {
      clientId: client.id,
      connectedAt: client.connectedAt,
      role: client.meta.role || null,
      activeClients: this.clients.size,
    };

    this._writeEvent(client, 'connected', connectedPayload);
    return client;
  }

  broadcast(eventName, payload = {}, filterFn = null) {
    const safeEvent = String(eventName || 'message').replace(/[\r\n]/g, '');
    const envelope = {
      id: ++this._eventSeq,
      event: safeEvent,
      timestamp: new Date().toISOString(),
      data: payload,
    };

    let delivered = 0;
    for (const client of Array.from(this.clients)) {
      if (typeof filterFn === 'function') {
        try {
          if (!filterFn(client)) continue;
        } catch {
          continue;
        }
      }
      if (this._writeEvent(client, safeEvent, envelope)) {
        delivered += 1;
      }
    }
    return delivered;
  }

  clientCount() {
    return this.clients.size;
  }

  closeAll() {
    if (this._keepAliveTimer) {
      clearInterval(this._keepAliveTimer);
      this._keepAliveTimer = null;
    }
    for (const client of Array.from(this.clients)) {
      try {
        client.res.end();
      } catch {
        // Ignore already-closed stream errors.
      }
      this.clients.delete(client);
    }
  }

  _writeEvent(client, eventName, dataObj) {
    try {
      if (client.res.writableEnded || client.res.destroyed) {
        this.clients.delete(client);
        return false;
      }
      const serialized = JSON.stringify(dataObj);
      client.res.write(`event: ${eventName}\ndata: ${serialized}\n\n`);
      return true;
    } catch {
      this.clients.delete(client);
      return false;
    }
  }

  _sendKeepAlive() {
    for (const client of Array.from(this.clients)) {
      try {
        if (client.res.writableEnded || client.res.destroyed) {
          this.clients.delete(client);
          continue;
        }
        client.res.write(`: keepalive ${Date.now()}\n\n`);
      } catch {
        this.clients.delete(client);
      }
    }
  }
}

module.exports = { SseHub };
