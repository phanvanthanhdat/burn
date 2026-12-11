'use strict';

class SseHub {
  constructor() {
    this.clients = new Set();
    this.eventSeq = 0;
  }

  subscribe(req, res) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, connectedAt: new Date().toISOString() })}\n\n`);

    const client = { res };
    this.clients.add(client);

    const timer = setInterval(() => {
      try {
        res.write(': keepalive\n\n');
      } catch {
        clearInterval(timer);
        this.clients.delete(client);
      }
    }, 25000);
    if (typeof timer.unref === 'function') timer.unref();

    req.on('close', () => {
      clearInterval(timer);
      this.clients.delete(client);
    });
  }

  publish(eventName, payload) {
    this.eventSeq += 1;
    const frame = `id: ${this.eventSeq}\nevent: ${eventName}\ndata: ${JSON.stringify({
      event: eventName,
      timestamp: new Date().toISOString(),
      data: payload,
    })}\n\n`;
    for (const client of Array.from(this.clients)) {
      try {
        client.res.write(frame);
      } catch {
        this.clients.delete(client);
      }
    }
  }

  closeAll() {
    for (const client of Array.from(this.clients)) {
      try {
        client.res.end();
      } catch {
        // ignore close error
      }
    }
    this.clients.clear();
  }
}

module.exports = { SseHub };
