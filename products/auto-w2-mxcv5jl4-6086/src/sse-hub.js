/* ============================================================================
 * DroneSecForge Real-Time Server-Sent Events (SSE) Broadcast Hub
 * ============================================================================ */

export class SseHub {
  constructor() {
    this.clients = new Set();
  }

  subscribe(req, res) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ service: 'DroneSecForge', ts: new Date().toISOString() })}\n\n`);
    this.clients.add(res);
    const keepalive = setInterval(() => {
      try {
        res.write(': keepalive\n\n');
      } catch {
        clearInterval(keepalive);
        this.clients.delete(res);
      }
    }, 25_000);
    keepalive.unref();
    req.on('close', () => {
      clearInterval(keepalive);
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
        // ignore
      }
    }
    this.clients.clear();
  }
}
