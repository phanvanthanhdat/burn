/**
 * HydroSecForge Real-Time Server-Sent Events (SSE) Hub
 * Streams dam safety gate evaluations, telemetry tamper alerts, EAP incidents,
 * firmware releases, and emergency freeze events to connected control rooms.
 */

export function createSseHub() {
  const clients = new Set();

  function subscribe(req, res) {
    res.writeHead(200, {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-transform',
      connection: 'keep-alive',
      'x-accel-buffering': 'no',
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ product: 'HydroSecForge', timestamp: new Date().toISOString() })}\n\n`);
    clients.add(res);

    const heartbeat = setInterval(() => {
      try {
        res.write(`: heartbeat ${Date.now()}\n\n`);
      } catch {
        cleanup();
      }
    }, 25000);
    if (typeof heartbeat.unref === 'function') heartbeat.unref();

    function cleanup() {
      clearInterval(heartbeat);
      clients.delete(res);
    }

    req.on('close', cleanup);
    res.on('error', cleanup);
  }

  function broadcast(eventType, payload) {
    const frame = `event: ${eventType}\ndata: ${JSON.stringify({ eventType, timestamp: new Date().toISOString(), payload })}\n\n`;
    for (const res of clients) {
      try {
        res.write(frame);
      } catch {
        clients.delete(res);
      }
    }
  }

  function closeAll() {
    for (const res of clients) {
      try {
        res.end();
      } catch {
        // ignore closed sockets
      }
    }
    clients.clear();
  }

  return {
    subscribe,
    broadcast,
    closeAll,
    clientCount: () => clients.size,
  };
}
