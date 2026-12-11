export class SseHub {
  constructor(maxClients = 100) {
    this.clients = new Set();
    this.maxClients = maxClients;
  }

  subscribe(req, res, filterFn = null) {
    if (this.clients.size >= this.maxClients) {
      res.writeHead(503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'SSE_CAPACITY_EXCEEDED' }));
      return;
    }

    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      'Connection': 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ ts: new Date().toISOString(), service: 'SearchForge' })}\n\n`);

    const client = { res, filterFn };
    this.clients.add(client);

    const heartbeat = setInterval(() => {
      try {
        res.write(': heartbeat\n\n');
      } catch {
        cleanup();
      }
    }, 25000);
    if (heartbeat.unref) heartbeat.unref();

    const cleanup = () => {
      clearInterval(heartbeat);
      this.clients.delete(client);
    };

    req.on('close', cleanup);
    req.on('error', cleanup);
  }

  broadcast(eventName, payload) {
    const data = JSON.stringify({ event: eventName, ts: new Date().toISOString(), ...payload });
    for (const client of this.clients) {
      if (client.filterFn && !client.filterFn(eventName, payload)) continue;
      try {
        client.res.write(`event: ${eventName}\ndata: ${data}\n\n`);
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
