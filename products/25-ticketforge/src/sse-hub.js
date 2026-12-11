'use strict';

class SseHub {
  constructor() {
    this.clients = new Set();
    this.seq = 0;
  }

  subscribe(res, filters = {}) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    const client = {
      res,
      workspaceId: filters.workspaceId || null,
      ticketId: filters.ticketId || null
    };
    this.clients.add(client);
    res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, workspaceId: client.workspaceId, ts: new Date().toISOString() })}\n\n`);

    const timer = setInterval(() => {
      if (res.writableEnded) {
        clearInterval(timer);
        this.clients.delete(client);
        return;
      }
      try {
        res.write(`: heartbeat ${Date.now()}\n\n`);
      } catch {
        clearInterval(timer);
        this.clients.delete(client);
      }
    }, 20000);
    if (typeof timer.unref === 'function') timer.unref();

    const cleanup = () => {
      clearInterval(timer);
      this.clients.delete(client);
    };
    res.on('close', cleanup);
    res.on('error', cleanup);
    return cleanup;
  }

  publish(eventName, payload, scope = {}) {
    this.seq += 1;
    const id = this.seq;
    const envelope = {
      id,
      event: eventName,
      ts: new Date().toISOString(),
      workspaceId: scope.workspaceId || null,
      data: payload
    };
    const frame = `id: ${id}\nevent: ${eventName}\ndata: ${JSON.stringify(envelope)}\n\n`;
    for (const client of Array.from(this.clients)) {
      if (client.res.writableEnded) {
        this.clients.delete(client);
        continue;
      }
      if (client.workspaceId && scope.workspaceId && client.workspaceId !== scope.workspaceId) continue;
      if (client.ticketId && scope.ticketId && client.ticketId !== scope.ticketId) continue;
      try {
        client.res.write(frame);
      } catch {
        this.clients.delete(client);
      }
    }
    return envelope;
  }

  closeAll() {
    for (const client of Array.from(this.clients)) {
      try {
        client.res.end();
      } catch {
        // ignore
      }
      this.clients.delete(client);
    }
  }
}

module.exports = { SseHub };
