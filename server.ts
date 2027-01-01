import { service } from "ziran";
import { parseJson } from "ziran";
import { decodeHex, encodeHex } from "../bytes/hex";

export interface Header {
  name: string;
  value: string;
}

export interface ServerRequest {
  clientId: number;
  method: string;
  path: string;
  headers: Header[];
  body: string;
}

export type ServerMessage =
  { clientId: number; text: string } | { clientId: number; bytes: number[] };

export interface ServerEvents {
  state: "events";
  opened: number[];
  requests: ServerRequest[];
  messages: ServerMessage[];
  closed: number[];
}

export type Result =
  | { state: "listening"; id: number; port: number }
  | { state: "pending" }
  | ServerEvents
  | { state: "responded" }
  | { state: "accepted" }
  | { state: "sent" }
  | { state: "closed" }
  | { state: "error"; error: string };

const transport = service("server");

function integer(n: number, min: number, max: number): boolean {
  return n >= min && n <= max && Math.floor(n) === n;
}

function id(n: number): boolean {
  return integer(n, 1, 2147483647);
}

function lower(name: string): string {
  let out = "";
  for (let i = 0; i < name.length; i++) {
    const c = name.charCodeAt(i);
    if (c >= 65 && c <= 90) {
      out += String.fromCharCode(c + 32);
    } else {
      out += name.charAt(i);
    }
  }
  return out;
}

function parse(request: string): Result {
  const response = transport(request);
  if (response === undefined) {
    return { state: "error", error: "unavailable" };
  }
  const parsed = parseJson(response);
  if (!parsed.ok || parsed.value === null || typeof parsed.value !== "object") {
    return { state: "error", error: "protocol" };
  }
  const v = parsed.value as {
    state?: unknown;
    id?: unknown;
    port?: unknown;
    error?: unknown;
    opened?: unknown;
    requests?: unknown;
    messages?: unknown;
    closed?: unknown;
  };
  if (v.state === "error" && typeof v.error === "string") {
    return { state: "error", error: v.error };
  }
  if (
    v.state === "listening" &&
    id(v.id as number) &&
    integer(v.port as number, 0, 65535)
  ) {
    return { state: "listening", id: v.id as number, port: v.port as number };
  }
  if (v.state === "pending") {
    return { state: "pending" };
  }
  if (v.state === "responded") {
    return { state: "responded" };
  }
  if (v.state === "accepted") {
    return { state: "accepted" };
  }
  if (v.state === "sent") {
    return { state: "sent" };
  }
  if (v.state === "closed") {
    return { state: "closed" };
  }
  if (
    v.state === "events" &&
    Array.isArray(v.opened) &&
    Array.isArray(v.requests) &&
    Array.isArray(v.messages) &&
    Array.isArray(v.closed)
  ) {
    const opened: number[] = [];
    for (let i = 0; i < (v.opened as unknown[]).length; i++) {
      const item = (v.opened as unknown[])[i];
      if (!id(item as number)) {
        return { state: "error", error: "protocol" };
      }
      opened.push(item as number);
    }
    const closed: number[] = [];
    for (let i = 0; i < (v.closed as unknown[]).length; i++) {
      const item = (v.closed as unknown[])[i];
      if (!id(item as number)) {
        return { state: "error", error: "protocol" };
      }
      closed.push(item as number);
    }
    const requests: ServerRequest[] = [];
    for (let i = 0; i < (v.requests as unknown[]).length; i++) {
      const request = (v.requests as unknown[])[i] as {
        clientId?: unknown;
        method?: unknown;
        path?: unknown;
        headers?: unknown;
        body?: unknown;
      };
      if (
        !id(request.clientId as number) ||
        typeof request.method !== "string" ||
        !request.method.length ||
        typeof request.path !== "string" ||
        !Array.isArray(request.headers) ||
        typeof request.body !== "string"
      ) {
        return { state: "error", error: "protocol" };
      }
      const headers: Header[] = [];
      for (let j = 0; j < (request.headers as unknown[]).length; j++) {
        const header = (request.headers as unknown[])[j] as {
          name?: unknown;
          value?: unknown;
        };
        if (typeof header.name !== "string" || typeof header.value !== "string") {
          return { state: "error", error: "protocol" };
        }
        headers.push({ name: header.name, value: header.value });
      }
      requests.push({
        clientId: request.clientId as number,
        method: request.method,
        path: request.path,
        headers,
        body: request.body
      });
    }
    const messages: ServerMessage[] = [];
    for (let i = 0; i < (v.messages as unknown[]).length; i++) {
      const message = (v.messages as unknown[])[i] as {
        clientId?: unknown;
        text?: unknown;
        bytes?: unknown;
      };
      if (!id(message.clientId as number)) {
        return { state: "error", error: "protocol" };
      }
      if (typeof message.text === "string") {
        messages.push({ clientId: message.clientId as number, text: message.text });
      } else if (typeof message.bytes === "string") {
        const bytes = decodeHex(message.bytes);
        if (bytes === undefined) {
          return { state: "error", error: "protocol" };
        }
        messages.push({ clientId: message.clientId as number, bytes });
      } else {
        return { state: "error", error: "protocol" };
      }
    }
    return { state: "events", opened, requests, messages, closed };
  }
  return { state: "error", error: "protocol" };
}

function token(text: string, max: number): boolean {
  if (!text.length || text.length > max) {
    return false;
  }
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (!(
      (c >= 48 && c <= 57) ||
      (c >= 65 && c <= 90) ||
      (c >= 97 && c <= 122) ||
      "!#$%&'*+-.^_`|~".includes(text.charAt(i))
    )) {
      return false;
    }
  }
  return true;
}

/** Private IPv4 addresses of this device on its active local networks. Wi-Fi and
 * Ethernet come first. The list is empty when no such network is available. */
export function lanAddresses(): string[] {
  const response = transport(JSON.stringify({ op: "lanAddresses" }));
  const parsed = parseJson(response === undefined ? "" : response);
  const addresses: string[] = [];
  if (!parsed.ok || parsed.value === null || typeof parsed.value !== "object") {
    return addresses;
  }
  const items = (parsed.value as { addresses?: unknown }).addresses;
  if (Array.isArray(items)) {
    for (let i = 0; i < (items as unknown[]).length; i++) {
      addresses.push((items as unknown[])[i] as string);
    }
  }
  return addresses;
}

/** `lanOnly` needs a `host` from `lanAddresses` and accepts only peers on the
 * same directly connected subnet. `inherited` takes the next socket that a
 * service manager opened for this program instead of opening one. It needs
 * `lanOnly` and port 0, and accepts peers on the subnet of any local address. */
export interface Options {
  port: number;
  host?: string;
  lanOnly?: boolean;
  inherited?: boolean;
}

export function listen(options: Options): Result {
  if (
    !options ||
    !integer(options.port, 0, 65535) ||
    (options.lanOnly !== undefined && typeof options.lanOnly !== "boolean") ||
    (options.inherited !== undefined && typeof options.inherited !== "boolean") ||
    (options.inherited === true &&
      (options.lanOnly !== true || options.host !== undefined || options.port !== 0)) ||
    (options.host !== undefined &&
      (typeof options.host !== "string" ||
        !options.host.length ||
        options.host.length > 255))
  ) {
    return { state: "error", error: "request" };
  }
  const host = options.host === undefined ? "" : (options.host as string);
  for (let i = 0; i < host.length; i++) {
    const c = host.charCodeAt(i);
    if (c <= 32 || c > 126) {
      return { state: "error", error: "request" };
    }
  }
  const lanOnly = options.lanOnly === true;
  if (options.inherited === true) {
    return parse('{"op":"listen","port":0,"lanOnly":true,"inherited":true}');
  }
  return parse(JSON.stringify({ op: "listen", port: options.port, host, lanOnly }));
}

export function poll(listener: number, waitMs = 0): Result {
  if (!id(listener) || !integer(waitMs, 0, 60000)) {
    return { state: "error", error: "request" };
  }
  return parse(JSON.stringify({ op: "poll", id: listener, waitMs }));
}

export function accept(listener: number, clientId: number): Result {
  if (!id(listener) || !id(clientId)) {
    return { state: "error", error: "request" };
  }
  return parse(JSON.stringify({ op: "accept", id: listener, clientId }));
}

export interface Response {
  status: number;
  headers?: Header[];
  body: string;
}

export function respond(
  listener: number,
  clientId: number,
  response: Response
): Result {
  if (
    !id(listener) ||
    !id(clientId) ||
    !response ||
    !integer(response.status, 200, 599) ||
    typeof response.body !== "string" ||
    response.body.length > 1048576 ||
    (response.headers !== undefined && !Array.isArray(response.headers)) ||
    (response.headers ? response.headers.length > 32 : false)
  ) {
    return { state: "error", error: "request" };
  }
  const headers: Header[] = [];
  const entries: Header[] = response.headers === undefined ? [] : response.headers;
  for (let i = 0; i < entries.length; i++) {
    const header = entries[i] as Header;
    if (
      !header ||
      !token(header.name, 128) ||
      typeof header.value !== "string" ||
      header.value.length > 8192 ||
      lower(header.name) === "content-length" ||
      lower(header.name) === "connection" ||
      lower(header.name) === "transfer-encoding"
    ) {
      return { state: "error", error: "request" };
    }
    for (let i = 0; i < header.value.length; i++) {
      const c = header.value.charCodeAt(i);
      if (c !== 9 && (c < 32 || c > 126)) {
        return { state: "error", error: "request" };
      }
    }
    headers.push({ name: header.name, value: header.value });
  }
  return parse(
    JSON.stringify({
      op: "respond",
      id: listener,
      clientId,
      status: response.status,
      headers,
      body: response.body
    })
  );
}

export function send(
  listener: number,
  clientId: number,
  message: string | number[]
): Result {
  if (!id(listener) || !id(clientId)) {
    return { state: "error", error: "request" };
  }
  if (typeof message === "string") {
    if (!message.length || message.length > 8388608) {
      return { state: "error", error: "request" };
    }
    return parse(JSON.stringify({ op: "send", id: listener, clientId, text: message }));
  }
  if (!Array.isArray(message) || !message.length || message.length > 8388608) {
    return { state: "error", error: "request" };
  }
  for (let i = 0; i < message.length; i++) {
    if (!integer(message[i], 0, 255)) {
      return { state: "error", error: "request" };
    }
  }
  return parse(
    JSON.stringify({ op: "send", id: listener, clientId, bytes: encodeHex(message) })
  );
}

export function closeClient(listener: number, clientId: number): Result {
  if (!id(listener) || !id(clientId)) {
    return { state: "error", error: "request" };
  }
  return parse(JSON.stringify({ op: "closeClient", id: listener, clientId }));
}

export function close(listener: number): Result {
  if (!id(listener)) {
    return { state: "error", error: "request" };
  }
  return parse(JSON.stringify({ op: "close", id: listener }));
}
