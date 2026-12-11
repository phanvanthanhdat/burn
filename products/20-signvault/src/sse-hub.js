export class SseHub {
  constructor() {
    this.clients = new Set();
  }

  subscribe(req, res) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      'Connection': 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ status: 'ok', ts: new Date().toISOString() })}\n\n`);
    this.clients.add(res);

    const keepAlive = setInterval(() => {
      try {
        res.write(': ping\n\n');
      } catch {
        clearInterval(keepAlive);
        this.clients.delete(res);
      }
    }, 25000);
    if (typeof keepAlive.unref === 'function') keepAlive.unref();

    req.on('close', () => {
      clearInterval(keepAlive);
      this.clients.delete(res);
    });
  }

  broadcast(event, payload) {
    const frame = `event: ${event}\ndata: ${JSON.stringify({ event, ...payload, ts: new Date().toISOString() })}\n\n`;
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
