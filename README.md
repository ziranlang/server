# Server

Non-blocking HTTP and WebSocket server on Linux
and Android. Import from `ziran/server/server`. The module exposes one native host
service (`server`) with a non-blocking poll model like the HTTP client: calls
return immediately, and `poll` drains connection events that arrived since the
last call. A dedicated service can use `poll(listener, waitMs)` to wait up to
60,000 milliseconds for socket activity when no events are ready. The default
is zero. A partial read or a queued write can wake the call without a message.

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

## Local network

Devices on the same Wi-Fi or Ethernet network can reach a `lanOnly` listener
without a server in between:

```ts
import { lanAddresses, listen } from "ziran/server/server";

const host = lanAddresses()[0];
if (host) {
  const started = listen({ host, port: 0, lanOnly: true });
}
```

`lanAddresses` returns the device's private IPv4 addresses (`10.0.0.0/8`,
`172.16.0.0/12`, `192.168.0.0/16`) on network interfaces that are active now.
Wi-Fi and Ethernet come before bridges of containers and virtual machines.
Loopback, VPN and cellular addresses are left out. The list is empty when there
is no local network. Read it again after the network changes.

With `lanOnly`, `listen` binds that one address and never a wildcard. `host` is
required: anything but a private IPv4 address in dotted form is the error
`request`, and an address that no active interface holds is the error
`network`. `poll` closes connections from outside the interface's own subnet
before reading from them. They are not reported and take no client slot. The
device itself may connect through its own address.

This limits who can connect; it does not identify them. Everyone on the network
can reach the port, traffic is not encrypted, and two networks that use the
same private range look alike. Authenticate and encrypt in the application, and
close the listener when it is no longer needed.

A service manager such as systemd can hold the port and start the program only
when somebody connects. `listen({ port: 0, lanOnly: true, inherited: true })`
takes over the next socket it passed (`LISTEN_FDS`), or answers the error
`unavailable`. That socket may belong to every address: `poll` still accepts
only peers on the subnet of the local address they connected to.

Run `python3 modules/server/lan.test.py` from the SDK checkout to check this in
private network namespaces.

## Limits

Limits follow the shared HTTP rules: 32 KiB of headers, 1 MiB request and
response bodies, 8 MiB websocket frames, 32 concurrent clients per listener,
and 4 listeners per program. The service is available on Linux and Android.
Browsers cannot open listening sockets and Windows has no provider yet: apps
still build there, every call returns the error `unavailable`, and
`lanAddresses` returns an empty list.

Nothing here starts threads or background work: all I/O happens inside the
non-blocking `poll` call from the guest program's own event loop.
