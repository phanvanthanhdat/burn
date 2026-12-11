export class SseHub {
  constructor() {
    this.adminClients = new Set();
    this.inboxClients = new Map(); // subscriberId -> Set<res>
    this.heartbeatTimer = setInterval(() => {
      this.broadcastComment('keepalive');
    }, 15000);
    if (typeof this.heartbeatTimer.unref === 'function') {
      this.heartbeatTimer.unref();
    }
  }

  addAdminClient(res) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ ts: new Date().toISOString(), scope: 'studio' })}\n\n`);
    this.adminClients.add(res);
    res.on('close', () => {
      this.adminClients.delete(res);
    });
  }

  addInboxClient(subscriberId, res) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ ts: new Date().toISOString(), scope: 'inbox', subscriberId })}\n\n`);
    if (!this.inboxClients.has(subscriberId)) {
      this.inboxClients.set(subscriberId, new Set());
    }
    const set = this.inboxClients.get(subscriberId);
    set.add(res);
    res.on('close', () => {
      set.delete(res);
      if (set.size === 0) this.inboxClients.delete(subscriberId);
    });
  }

  emitStudio(eventName, data) {
    const payload = `event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const res of this.adminClients) {
      try {
        res.write(payload);
      } catch {
        this.adminClients.delete(res);
      }
    }
  }

  emitInbox(subscriberId, eventName, data) {
    const set = this.inboxClients.get(subscriberId);
    if (!set) return;
    const payload = `event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const res of set) {
      try {
        res.write(payload);
      } catch {
        set.delete(res);
      }
    }
  }

  broadcastComment(comment) {
    const line = `: ${comment}\n\n`;
    for (const res of this.adminClients) {
      try { res.write(line); } catch { this.adminClients.delete(res); }
    }
    for (const set of this.inboxClients.values()) {
      for (const res of set) {
        try { res.write(line); } catch { set.delete(res); }
      }
    }
  }

  closeAll() {
    clearInterval(this.heartbeatTimer);
    for (const res of this.adminClients) {
      try { res.end(); } catch { /* ignore */ }
    }
    this.adminClients.clear();
    for (const set of this.inboxClients.values()) {
      for (const res of set) {
        try { res.end(); } catch { /* ignore */ }
      }
    }
    this.inboxClients.clear();
  }
}
