'use strict';

class SseHub {
  constructor() {
    this.clients = new Set();
  }

  addClient(res) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Content-Type-Options': 'nosniff',
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, ts: new Date().toISOString() })}\n\n`);
    this.clients.add(res);
    res.on('close', () => {
      this.clients.delete(res);
    });
  }

  broadcast(eventName, payload) {
    const frame = `event: ${eventName}\ndata: ${JSON.stringify({
      event: eventName,
      timestamp: new Date().toISOString(),
      payload,
    })}\n\n`;
    for (const res of Array.from(this.clients)) {
      try {
        res.write(frame);
      } catch {
        this.clients.delete(res);
      }
    }
  }

  closeAll() {
    for (const res of Array.from(this.clients)) {
      try {
        res.end();
      } catch {
        // ignore closed sockets
      }
    }
    this.clients.clear();
  }
}

module.exports = {
  SseHub,
};
