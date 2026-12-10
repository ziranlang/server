# Server source security audit

An internal authored source review of this module, kept separate from tests,
benchmarks and self-reporting. It records what was reviewed, the findings with
evidence, and the limits of the review. This is not an external independent
audit and makes no such claim.

## Scope and method

Reviewed files (SHA-256 in report.json): server.c, server.ts, service.json,
zx-package.json at the module git HEAD
5ea578e89a6c5af01f986ba8bd662eab96c5013c. The review covered the socket
lifecycle (numeric bind with AI_NUMERICHOST, non-blocking accept/read/write),
the HTTP request parser (method, path, header and body caps, printable-ASCII
validation, Content-Length framing), the response writer (status range,
header token validation against CRLF injection), the WebSocket upgrade (RFC
6455 key handling, masked-frame enforcement, fragmentation, UTF-8 text
validation, close codes), per-client and per-listener capacity limits, root
registration of poll-held values, and error semantics shared with the TS
entry.

Method: full line review of each file, then focused verification. A temporary
harness in /var/tmp exercised listen/respond pipelining, websocket accept,
text/binary frames, fragmentation, ping/pong and close codes against real
loopback sockets (14/14 checks); it was deleted after the review and no probe
remains in the module. server.c compiles clean with -Wall -Wextra. No exploit
or reproduction work was performed and none is needed here.

## Findings

See report.json for the machine-readable list with evidence. Summary:

- SERVER-1 (low, accepted): SHA-1 exists only as the RFC 6455 handshake
  identifier; it authenticates nothing and must not be reused elsewhere.
- SERVER-2 (low, accepted): a complete header block is admitted up to the
  input cap rather than SERVER_HEADER_MAX; per-field caps still bound parsing.
- SERVER-3 (low, accepted): strtol-based Content-Length ignores trailing
  garbage; framing cannot desynchronize because responses always close.
- SERVER-4 (low, accepted): validated response headers longer than the 256
  byte scratch line are dropped, never mangled; no CRLF injection path.
- SERVER-5 (low, open): fixed capacity limits shed load by closing excess or
  oversized connections; memory stays bounded and hosts cannot be blocked.

## Exclusions

- The kernel TCP stack and platform socket behavior were not audited; the
  module delegates them and binds numeric hosts only.
- TLS is out of scope: listeners bind plain TCP; termination by a fronting
  proxy is the embedder's responsibility.
- No side-channel, timing, fuzzing or penetration testing was performed; the
  owner scoped this audit to source review with safe boundary coverage.
