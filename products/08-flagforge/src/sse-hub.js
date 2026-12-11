import crypto from 'node:crypto';

/**
 * Real-Time Server-Sent Events (SSE) Broadcast Hub for FlagForge.
 * Allows connected Node.js SDKs and browser consoles to receive instant (<10ms)
 * push updates on flag mutations, kill-switches, segment edits, and rollouts.
 */
export class SseHub {
  constructor({ heartbeatMs = 20_000 } = {}) {
    this.clients = new Map();
    this.eventSeq = 0;
    this.heartbeatMs = heartbeatMs;
    this.heartbeatTimer = null;
  }

  startHeartbeat() {
    if (this.heartbeatTimer || this.heartbeatMs <= 0) return;
    this.heartbeatTimer = setInterval(() => {
      for (const client of this.clients.values()) {
        try {
          client.res.write(`: heartbeat ${new Date().toISOString()}\n\n`);
        } catch {
          this.removeClient(client.id);
        }
      }
    }, this.heartbeatMs);
    if (typeof this.heartbeatTimer.unref === 'function') {
      this.heartbeatTimer.unref();
    }
  }

  stopHeartbeat() {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  addClient(res, { environment = '*', clientSideOnly = false, label = 'sdk' } = {}) {
    const id = `sse_${crypto.randomBytes(6).toString('hex')}`;
    const client = {
      id,
      res,
      environment,
      clientSideOnly,
      label,
      connectedAt: new Date().toISOString()
    };
    this.clients.set(id, client);
    this.startHeartbeat();
    return client;
  }

  removeClient(id) {
    const client = this.clients.get(id);
    if (client) {
      this.clients.delete(id);
      try {
        if (!client.res.writableEnded) client.res.end();
      } catch {
        // Ignore already-closed socket errors
      }
    }
  }

  sendToClient(client, eventName, data) {
    if (!client || client.res.writableEnded) return false;
    this.eventSeq += 1;
    const payload = `id: ${this.eventSeq}\nevent: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`;
    try {
      client.res.write(payload);
      return true;
    } catch {
      this.removeClient(client.id);
      return false;
    }
  }

  broadcast(eventName, data, { environment = '*', clientSideOnlyVisible = true } = {}) {
    let delivered = 0;
    for (const client of this.clients.values()) {
      if (environment !== '*' && client.environment !== '*' && client.environment !== environment) {
        continue;
      }
      if (client.clientSideOnly && !clientSideOnlyVisible) {
        continue;
      }
      if (this.sendToClient(client, eventName, data)) {
        delivered += 1;
      }
    }
    return delivered;
  }

  getStats() {
    const byEnv = {};
    for (const c of this.clients.values()) {
      byEnv[c.environment] = (byEnv[c.environment] || 0) + 1;
    }
    return {
      connectedClients: this.clients.size,
      byEnvironment: byEnv,
      clients: [...this.clients.values()].map((c) => ({
        id: c.id,
        environment: c.environment,
        clientSideOnly: c.clientSideOnly,
        label: c.label,
        connectedAt: c.connectedAt
      }))
    };
  }

  closeAll() {
    this.stopHeartbeat();
    for (const id of [...this.clients.keys()]) {
      this.removeClient(id);
    }
  }
}
