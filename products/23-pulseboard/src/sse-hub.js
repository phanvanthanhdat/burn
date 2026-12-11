export class SseHub {
  constructor() {
    this.clients = new Set();
  }

  subscribe(res, meta = {}) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    const client = { res, meta, connectedAt: Date.now() };
    this.clients.add(client);
    res.write(`event: connected\ndata: ${JSON.stringify({ status: 'ok', connectedAt: new Date().toISOString() })}\n\n`);

    const keepAlive = setInterval(() => {
      try {
        res.write(': keepalive\n\n');
      } catch {
        this.unsubscribe(client, keepAlive);
      }
    }, 25000);
    if (typeof keepAlive.unref === 'function') keepAlive.unref();

    res.on('close', () => this.unsubscribe(client, keepAlive));
    res.on('error', () => this.unsubscribe(client, keepAlive));
    return client;
  }

  unsubscribe(client, timer) {
    if (timer) clearInterval(timer);
    this.clients.delete(client);
  }

  broadcast(event, data, allowedWorkspaceIds = null) {
    const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const client of this.clients) {
      if (
        Array.isArray(client.meta.allowedWorkspaceIds) &&
        client.meta.allowedWorkspaceIds.length > 0 &&
        data &&
        data.workspaceId &&
        !client.meta.allowedWorkspaceIds.includes(data.workspaceId)
      ) {
        continue;
      }
      if (
        Array.isArray(allowedWorkspaceIds) &&
        client.meta.workspaceId &&
        !allowedWorkspaceIds.includes(client.meta.workspaceId)
      ) {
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
