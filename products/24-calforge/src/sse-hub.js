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
    const client = {
      res,
      workspaceId: filter.workspaceId || null,
      keepAlive: setInterval(() => {
        try {
          res.write(': keepalive\n\n');
        } catch {
          this.remove(client);
        }
      }, 25000)
    };
    client.keepAlive.unref?.();
    this.clients.add(client);
    res.write(`event: connected\ndata: ${JSON.stringify({ status: 'ok', workspaceId: client.workspaceId })}\n\n`);
    req.on('close', () => this.remove(client));
    return client;
  }

  remove(client) {
    if (!this.clients.has(client)) return;
    clearInterval(client.keepAlive);
    this.clients.delete(client);
    try {
      client.res.end();
    } catch {
      // ignore already closed
    }
  }

  publish(eventName, payload, workspaceId = null) {
    const frame = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const client of Array.from(this.clients)) {
      if (client.workspaceId && workspaceId && client.workspaceId !== workspaceId) {
        continue;
      }
      try {
        client.res.write(frame);
      } catch {
        this.remove(client);
      }
    }
  }

  closeAll() {
    for (const client of Array.from(this.clients)) {
      this.remove(client);
    }
  }
}
