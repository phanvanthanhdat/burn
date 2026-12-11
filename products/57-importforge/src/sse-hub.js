'use strict';

class SseHub {
  constructor() {
    this.clients = new Set();
  }

  subscribe(req, res) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ status: 'ok', timestamp: new Date().toISOString() })}\n\n`);
    this.clients.add(res);
    req.on('close', () => {
      this.clients.delete(res);
    });
  }

  broadcast(eventName, payload) {
    const frame = `event: ${eventName}\ndata: ${JSON.stringify({ event: eventName, timestamp: new Date().toISOString(), data: payload })}\n\n`;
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
        // ignore
      }
    }
    this.clients.clear();
  }
}

module.exports = { SseHub };
