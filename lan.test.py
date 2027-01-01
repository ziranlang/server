"""LAN listener check in private network namespaces; no real network is used."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
ZIRAN = os.environ.get("ZIRAN_TEST_COMPILER", str(ROOT / "ziran"))
GET = """import socket, sys
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 5)
try:
    s.sendall(b"GET / HTTP/1.1\\r\\nHost: lan\\r\\n\\r\\n")
    data = b""
    while part := s.recv(4096):
        data += part
except ConnectionError:
    data = b""
print("answered" if data.endswith(b"lan") else data)"""

if len(sys.argv) == 1:
    with tempfile.TemporaryDirectory(prefix="ziran-lan-") as scratch:
        image = str(Path(scratch) / "lan-test.zx")
        subprocess.run([ZIRAN, "build", str(Path(__file__).with_suffix(".ts")), "-o", image],
                       cwd=ROOT, check=True)
        sys.exit(subprocess.run(["unshare", "-rn", sys.executable, __file__, image]).returncode)


def ip(command, *prefix):
    subprocess.run([*prefix, "ip", *command.split()], check=True)


class Peer:
    """A second device: its own network namespace at the end of a cable."""

    def __init__(self, link, address, route=None):
        self.process = subprocess.Popen(["unshare", "-n", "sh", "-c", "echo; exec sleep 300"],
                                        stdout=subprocess.PIPE)
        self.process.stdout.readline()
        self.enter = ["nsenter", "-t", str(self.process.pid), "-n"]
        ip(f"link set {link} netns {self.process.pid}")
        ip(f"addr add {address} dev {link}", *self.enter)
        ip(f"link set {link} up", *self.enter)
        if route:
            ip(f"route add default via {route}", *self.enter)

    def get(self, host, port):
        return request(host, port, *self.enter)


def request(host, port, *prefix):
    done = subprocess.run([*prefix, sys.executable, "-c", GET, host, str(port)],
                          capture_output=True, text=True, timeout=20)
    return done.stdout.strip() if not done.returncode else done.stderr.splitlines()[-1].split(":")[0]


# The bridge exists first, so interface order alone would list it first.
ip("link set lo up")
ip("addr add 10.8.0.1/24 dev lo")
ip("link add br0 type bridge")
ip("addr add 172.20.0.1/16 dev br0")
ip("link set br0 up")
ip("link add port0 type veth peer name far0")
ip("link set port0 master br0")
ip("link set port0 up")
ip("link add wlan0 type veth peer name near0")
ip("addr add 192.168.50.5/24 dev wlan0")
ip("link set wlan0 up")
ip("link add dummy0 type dummy")
ip("addr add 10.9.0.1/24 dev dummy0")
ip("link set dummy0 up")
ip("link add net0 type veth peer name net1")
ip("addr add 203.0.113.5/24 dev net0")
ip("link set net0 up")
ip("link set net1 up")
ip("link add off0 type veth peer name off1")
ip("addr add 192.168.60.1/24 dev off0")
near = Peer("near0", "192.168.50.9/24")
far = Peer("far0", "172.20.0.2/16", "172.20.0.1")
guest = subprocess.Popen([ZIRAN, "run", sys.argv[1]], cwd=ROOT, stdout=subprocess.PIPE, text=True)
try:
    started = json.loads(guest.stdout.readline())
    port = started["lan"]

    def state(path="/"):
        with socket.create_connection(("127.0.0.1", started["local"]), 5) as control:
            control.sendall(f"GET {path} HTTP/1.1\r\n\r\n".encode())
            reply = b""
            while part := control.recv(4096):
                reply += part
        return json.loads(reply.split(b"\r\n\r\n", 1)[1])

    def expect(actual, wanted, what):
        assert actual == wanted, f"{what}: {actual!r}"

    expect(started["addresses"], ["192.168.50.5", "172.20.0.1"], "active private links, Wi-Fi first")
    # More strangers than client slots: none may appear or occupy one.
    for _ in range(20):
        expect(far.get("192.168.50.5", port), "b''", "a peer from another subnet")
    seen = state()
    expect((seen["opened"], seen["requests"], seen["closed"]), (0, 0, 0), "strangers stay unseen")
    expect(near.get("192.168.50.5", port), "answered", "a peer on the same subnet")
    expect(request("192.168.50.5", port), "answered", "this device through its own address")
    expect(far.get("172.20.0.1", port), "ConnectionRefusedError", "the other private address")
    expect(request("127.0.0.1", port), "ConnectionRefusedError", "loopback")
    expect(request("203.0.113.5", port), "ConnectionRefusedError", "the public address")
    expect(state()["opened"], 2, "accepted peers")
    # The peer keeps its cable and private address but leaves the subnet.
    ip("addr del 192.168.50.5/24 dev wlan0")
    ip("addr add 192.168.50.5/30 dev wlan0")
    ip("route add 192.168.50.0/24 dev wlan0")
    expect(near.get("192.168.50.5", port), "b''", "a neighbor outside the current subnet")
    ip("link set wlan0 down")
    expect(request("192.168.50.5", port), "b''", "an address without an active link")
    last = state("/stop")
    expect((last["addresses"], last["opened"]), (["172.20.0.1"], 2), "after the link went down")
    expect(guest.wait(20), 0, "guest exit")
    print("PASS lanAddresses and lanOnly")
    # A service manager opened the socket on every address and starts the program on demand.
    ip("link set wlan0 up")
    ip("addr del 192.168.50.5/30 dev wlan0")
    ip("addr add 192.168.50.6/24 dev wlan0")
    with socket.socket() as opened:
        opened.bind(("0.0.0.0", 0))
        opened.listen()
        port = opened.getsockname()[1]
        guest = subprocess.Popen(
            ["sh", "-c", f'exec 3<&{opened.fileno()}; LISTEN_FDS=1 LISTEN_PID=$$ exec "$@"', "sh",
             ZIRAN, "run", sys.argv[1], "--inherited"],
            cwd=ROOT, stdout=subprocess.PIPE, text=True, pass_fds=[opened.fileno()])
        started = json.loads(guest.stdout.readline())
    expect(started["lan"], port, "the inherited port")
    expect(near.get("192.168.50.6", port), "answered", "a peer through the first network")
    expect(far.get("172.20.0.1", port), "answered", "a peer through the second network")
    expect(far.get("192.168.50.6", port), "b''", "a peer from another subnet, inherited")
    expect(request("127.0.0.1", port), "b''", "loopback, inherited")
    expect(request("203.0.113.5", port), "b''", "the public address, inherited")
    expect(state("/stop")["opened"], 2, "accepted peers, inherited")
    expect(guest.wait(20), 0, "inherited guest exit")
    print("PASS inherited listener")
finally:
    guest.kill()
    near.process.kill()
    far.process.kill()
