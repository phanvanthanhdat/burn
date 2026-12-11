/**
 * Zero-dependency Server-Sent Events (SSE) Hub for PQCForge real-time telemetry.
 */
export class SseHub {
  constructor(maxClients = 100) {
    this.clients = new Set();
    this.maxClients = maxClients;
  }

  subscribe(req, res) {
    if (this.clients.size >= this.maxClients) {
      res.writeHead(503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'SSE subscriber capacity reached' }));
      return;
    }

    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });

    const client = {
      res,
      connectedAt: new Date().toISOString(),
    };
    this.clients.add(client);

    res.write(`event: connected\ndata: ${JSON.stringify({ status: 'connected', ts: client.connectedAt })}\n\n`);

    const keepAlive = setInterval(() => {
      if (!res.writableEnded) {
        res.write(': keepalive\n\n');
      }
    }, 25_000);
    keepAlive.unref?.();

    const cleanup = () => {
      clearInterval(keepAlive);
      this.clients.delete(client);
    };

    req.on('close', cleanup);
    res.on('close', cleanup);
    res.on('error', cleanup);
  }

  broadcast(eventType, payload) {
    const frame = `event: ${eventType}\ndata: ${JSON.stringify({
      type: eventType,
      timestamp: new Date().toISOString(),
      payload,
    })}\n\n`;
    for (const client of this.clients) {
      if (client.res.writableEnded) {
        this.clients.delete(client);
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
        // Ignore
      }
    }
    this.clients.clear();
  }
}
