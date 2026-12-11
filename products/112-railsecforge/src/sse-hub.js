'use strict';

class SseHub {
  constructor() {
    this.clients = new Set();
  }

  addClient(res, actor) {
    const client = { res, actor };
    this.clients.add(client);
    res.write(
      `event: connected\ndata: ${JSON.stringify({ ok: true, ts: new Date().toISOString(), role: actor.role })}\n\n`
    );
    res.on('close', () => {
      this.clients.delete(client);
    });
    return client;
  }

  broadcast(eventName, payload, assessorScope = 'ALL') {
    const data = `event: ${eventName}\ndata: ${JSON.stringify({ event: eventName, ts: new Date().toISOString(), data: payload })}\n\n`;
    for (const client of this.clients) {
      const scope = client.actor && client.actor.assessorScope ? client.actor.assessorScope : 'ALL';
      if (
        scope !== 'ALL' &&
        assessorScope !== 'ALL' &&
        String(scope).toUpperCase() !== String(assessorScope).toUpperCase()
      ) {
        continue;
      }
      try {
        client.res.write(data);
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
        // ignore closed sockets
      }
    }
    this.clients.clear();
  }
}

module.exports = { SseHub };
