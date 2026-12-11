'use strict';

class SseHub {
  constructor() {
    this.clients = new Set();
  }

  addClient(res, filter = {}) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, ts: new Date().toISOString() })}\n\n`);
    const client = { res, filter };
    this.clients.add(client);
    res.on('close', () => {
      this.clients.delete(client);
    });
    return client;
  }

  broadcast(event, data, programId = null) {
    const payload = `event: ${event}\ndata: ${JSON.stringify({
      event,
      programId,
      ts: new Date().toISOString(),
      data
    })}\n\n`;
    for (const client of this.clients) {
      if (client.filter.programId && programId && client.filter.programId !== programId) {
        continue;
      }
      if (client.filter.partnerId && data && data.partnerId && client.filter.partnerId !== data.partnerId) {
        continue;
      }
      try {
        client.res.write(payload);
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

module.exports = { SseHub };
