'use strict';

class SseHub {
  constructor() {
    this.clients = new Set();
  }

  addClient(res, workspaceId = null) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    res.write(': connected\n\n');
    const client = { res, workspaceId };
    this.clients.add(client);
    const keepAlive = setInterval(() => {
      try {
        res.write(': ping\n\n');
      } catch {
        this.removeClient(client);
      }
    }, 25000);
    if (keepAlive.unref) keepAlive.unref();
    client.keepAlive = keepAlive;
    res.on('close', () => this.removeClient(client));
    return client;
  }

  removeClient(client) {
    if (!client) return;
    if (client.keepAlive) clearInterval(client.keepAlive);
    this.clients.delete(client);
  }

  broadcast(event, data, workspaceId = null) {
    const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const client of this.clients) {
      if (workspaceId && client.workspaceId && client.workspaceId !== workspaceId) {
        continue;
      }
      try {
        client.res.write(payload);
      } catch {
        this.removeClient(client);
      }
    }
  }

  closeAll() {
    for (const client of Array.from(this.clients)) {
      try {
        if (client.keepAlive) clearInterval(client.keepAlive);
        client.res.end();
      } catch {
        // ignore closed sockets
      }
      this.clients.delete(client);
    }
  }
}

module.exports = { SseHub };
