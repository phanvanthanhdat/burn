/**
 * CCUSSecForge Real-Time Server-Sent Events (SSE) Telemetry & Event Hub.
 * Zero external dependencies — native HTTP chunked streaming with heartbeat & cleanup.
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
    res.write(`event: connected\ndata: ${JSON.stringify({ product: 'CCUSSecForge', connectedAt: new Date().toISOString() })}\n\n`);

    const client = { res };
    clients.add(client);

    const heartbeat = setInterval(() => {
      try {
        res.write(`: heartbeat ${Date.now()}\n\n`);
      } catch {
        cleanup();
      }
    }, 25000);
    heartbeat.unref?.();

    function cleanup() {
      clearInterval(heartbeat);
      clients.delete(client);
    }

    req.on('close', cleanup);
    res.on('error', cleanup);
    return cleanup;
  }

  function broadcast(eventType, payload) {
    const frame = `event: ${eventType}\ndata: ${JSON.stringify({
      eventType,
      timestamp: new Date().toISOString(),
      payload,
    })}\n\n`;
    for (const client of clients) {
      try {
        client.res.write(frame);
      } catch {
        clients.delete(client);
      }
    }
  }

  function closeAll() {
    for (const client of clients) {
      try {
        client.res.end();
      } catch {
        // ignore close error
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
