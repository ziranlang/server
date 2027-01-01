import { print } from "ziran";
import { argv, sleep } from "../process/process";
import type { Result } from "./server";
import { close, lanAddresses, listen, poll, respond } from "./server";

function check(value: boolean, message: string): void {
  if (!value) {
    throw new Error(message);
  }
}

function refused(options: any, error: string): void {
  const result: Result = listen(options);
  check(
    result.state === "error" && result.error === error,
    "refused as " + error + ": " + JSON.stringify(options)
  );
}

/* The driver reads the counts of the LAN listener from a loopback listener. */
export function main(): void {
  const addresses = lanAddresses();
  const host = addresses[0];
  refused({ port: 0, lanOnly: true }, "request");
  refused({ port: 0, host, lanOnly: "yes" }, "request");
  refused({ port: 0, host, lanOnly: 1 }, "request");
  for (const name of [
    "0.0.0.0",
    "127.0.0.1",
    "::",
    "::1",
    "localhost",
    "203.0.113.5",
    "172.15.0.1",
    "172.32.0.1",
    "169.254.1.1",
    "192.168.50",
    "192.168.050.5"
  ]) {
    refused({ port: 0, host: name, lanOnly: true }, "request");
  }
  for (const name of ["192.168.77.7", "192.168.60.1", "10.8.0.1", "10.9.0.1"]) {
    refused({ port: 0, host: name, lanOnly: true }, "network");
  }
  refused({ port: 0, inherited: true }, "request");
  refused({ port: 0, host, lanOnly: true, inherited: true }, "request");
  refused({ port: 1, lanOnly: true, inherited: true }, "request");
  const given = argv().includes("--inherited");
  if (!given) {
    refused({ port: 0, lanOnly: true, inherited: true }, "unavailable");
  }
  const lan = listen(
    given
      ? { port: 0, lanOnly: true, inherited: true }
      : { port: 0, host, lanOnly: true }
  );
  if (given) {
    refused({ port: 0, lanOnly: true, inherited: true }, "unavailable");
  }
  const local = listen({ port: 0, host: "127.0.0.1", lanOnly: false });
  if (lan.state !== "listening" || local.state !== "listening") {
    throw new Error("listeners start");
  }
  print(JSON.stringify({ addresses, lan: lan.port, local: local.port }));
  let opened = 0,
    requests = 0,
    closed = 0,
    running = true;
  while (running) {
    const events = poll(lan.id, given ? 20 : 0);
    if (events.state === "events") {
      opened += events.opened.length;
      closed += events.closed.length;
      for (const request of events.requests) {
        requests++;
        respond(lan.id, request.clientId, { status: 200, body: "lan" });
      }
    }
    const control = poll(local.id);
    if (control.state === "events") {
      for (const request of control.requests) {
        const body = JSON.stringify({
          addresses: lanAddresses(),
          opened,
          requests,
          closed
        });
        respond(local.id, request.clientId, { status: 200, body });
        running = request.path !== "/stop";
      }
    }
    sleep(2);
  }
  close(lan.id);
  close(local.id);
}
