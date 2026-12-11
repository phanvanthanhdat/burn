/**
 * Server-Sent Events (SSE) Real-Time Broadcast Hub for H2SecForge.
 */
export class SseHub {
  constructor() {
    this.clients = new Set();
  }

  addClient(res, filterFacilityId = null) {
    const client = { res, filterFacilityId, connectedAt: Date.now() };
    this.clients.add(client);
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ status: 'connected', product: 'H2SecForge', ts: new Date().toISOString() })}\n\n`);
    res.on('close', () => {
      this.clients.delete(client);
    });
    return client;
  }

  broadcast(eventName, payload) {
    const line = `event: ${eventName}\ndata: ${JSON.stringify({ ...payload, ts: new Date().toISOString() })}\n\n`;
    for (const client of this.clients) {
      if (client.filterFacilityId && payload?.facilityId && client.filterFacilityId !== payload.facilityId) {
        continue;
      }
      try {
        client.res.write(line);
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

  getClientCount() {
    return this.clients.size;
  }
}
