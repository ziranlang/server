# Server

Non-blocking HTTP and WebSocket server for portable ZX programs on native
hosts. Import from `ziran/server/server`. The module exposes one native host
service (`server`) with a non-blocking poll model like the HTTP client: calls
return immediately, and `poll` drains connection events that arrived since the
last call.

```ts
import { listen, poll, respond, accept, send, close } from "ziran/server/server";

const started = listen({ port: 8080, host: "127.0.0.1" });
if (started.state === "listening") {
  const events = poll(started.id);
  if (events.state === "events") {
    for (let i = 0; i < events.requests.length; i++) {
      const request = events.requests[i];
      respond(started.id, request.clientId, {
        status: 200,
        headers: [{ name: "Content-Type", value: "text/html" }],
        body: "<h1>hello</h1>"
      });
    }
  }
}
```

`listen` binds an IPv4 or IPv6 numeric host (default `127.0.0.1`) and reports
the bound port. `poll` returns `{state: "pending"}` or event lists: `opened`
client ids, `requests` (method, path, headers, body), `messages` (websocket
text or bytes as arrays), and `closed` client ids. HTTP requests are answered
with `respond`, which sends one response with `Connection: close` and closes
the connection. A websocket client first appears as a request; after checking
its headers, `accept` completes the 101 handshake, `send` writes text or
binary frames, and `closeClient` performs the closing handshake. Pings are
answered automatically. Escape or dropping the listener with `close` releases
everything.

Limits follow the shared HTTP rules: 32 KiB of headers, 1 MiB request and
response bodies, 8 MiB websocket frames, 32 concurrent clients per listener,
and 4 listeners per program. The service is available only on native hosts;
web and Android builds fail explicitly because browsers cannot open listening
sockets and the Android runtime does not provide this service.

Nothing here starts threads or background work: all I/O happens inside the
non-blocking `poll` call from the guest program's own event loop.
