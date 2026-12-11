export class SseHub {
  constructor(maxClients = 100) {
    this.clients = new Set();
    this.maxClients = maxClients;
    this.heartbeat = setInterval(() => {
      for (const res of this.clients) {
        try {
          res.write(': heartbeat\n\n');
        } catch {
          this.clients.delete(res);
        }
      }
    }, 25000);
    if (typeof this.heartbeat.unref === 'function') {
      this.heartbeat.unref();
    }
  }

  subscribe(req, res) {
    if (this.clients.size >= this.maxClients) {
      res.writeHead(503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'SSE_CAPACITY_REACHED' }));
      return;
    }
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Content-Type-Options': 'nosniff'
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ status: 'CONNECTED', ts: new Date().toISOString() })}\n\n`);
    this.clients.add(res);
    req.on('close', () => {
      this.clients.delete(res);
    });
  }

  broadcast(eventName, payload) {
    const frame = `event: ${eventName}\ndata: ${JSON.stringify({ ...payload, ts: new Date().toISOString() })}\n\n`;
    for (const res of this.clients) {
      try {
        res.write(frame);
      } catch {
        this.clients.delete(res);
      }
    }
  }

  close() {
    clearInterval(this.heartbeat);
    for (const res of this.clients) {
      try {
        res.end();
      } catch {
        // ignore
      }
    }
    this.clients.clear();
  }
}
