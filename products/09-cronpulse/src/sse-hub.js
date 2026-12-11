/**
 * CronPulse Real-Time Server-Sent Events (SSE) Hub.
 * Broadcasts ping, anomaly, incident, and monitor status transitions to live Operations Studio clients.
 */
export class SseHub {
  constructor() {
    this.clients = new Set();
    this.eventSeq = 0;
  }

  subscribe(res, { environment = '*' } = {}) {
    res.writeHead(200, {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-transform',
      connection: 'keep-alive',
      'x-accel-buffering': 'no'
    });

    const client = { res, environment };
    this.clients.add(client);

    const welcomeId = ++this.eventSeq;
    res.write(`id: ${welcomeId}\nevent: connected\ndata: ${JSON.stringify({ connectedAt: new Date().toISOString(), activeClients: this.clients.size })}\n\n`);

    const keepAlive = setInterval(() => {
      try {
        res.write(`: heartbeat ${Date.now()}\n\n`);
      } catch {
        clearInterval(keepAlive);
        this.clients.delete(client);
      }
    }, 20_000);
    if (typeof keepAlive.unref === 'function') keepAlive.unref();

    res.on('close', () => {
      clearInterval(keepAlive);
      this.clients.delete(client);
    });

    return client;
  }

  broadcast(eventName, payload, environment = '*') {
    const id = ++this.eventSeq;
    const frame = `id: ${id}\nevent: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const client of this.clients) {
      if (client.environment !== '*' && environment !== '*' && client.environment !== environment) {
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
        // ignore closed sockets
      }
    }
    this.clients.clear();
  }

  size() {
    return this.clients.size;
  }
}
