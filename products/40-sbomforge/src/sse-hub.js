'use strict';

class SseHub {
  constructor(maxClients = 100) {
    this.clients = new Set();
    this.maxClients = maxClients;
  }

  subscribe(res) {
    if (this.clients.size >= this.maxClients) {
      res.writeHead(503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'SSE_CAPACITY_EXCEEDED' }));
      return;
    }
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ ts: new Date().toISOString() })}\n\n`);
    this.clients.add(res);
    res.on('close', () => {
      this.clients.delete(res);
    });
  }

  broadcast(event, data) {
    const payload = `event: ${event}\ndata: ${JSON.stringify({ ...data, ts: new Date().toISOString() })}\n\n`;
    for (const res of this.clients) {
      try {
        res.write(payload);
      } catch {
        this.clients.delete(res);
      }
    }
  }

  closeAll() {
    for (const res of this.clients) {
      try {
        res.end();
      } catch {
        // ignore closed sockets
      }
    }
    this.clients.clear();
  }
}

module.exports = { SseHub };
